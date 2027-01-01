use crate::ci_sec;
use crate::config::Config;
use crate::exposure::{self, SupabaseContext};
use crate::git::{self, FileChange, FileStatus};
use crate::policy::{BaselineEntry, BaselineFile, PolicyConfig, PolicyOverride, RuleLevel};
use crate::report::{Finding, Severity};
use crate::secrets;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const RULE_CODE: &str = "KEEN010";
pub const CHECK_NAME: &str = "tamper-detection";

const KEENRULE_WORKFLOW_MARKERS: &[&str] = &[
    "keenrule check",
    "keenrule hook-",
    "michaelbrewer/keenrule",
    "keenrule-guardrail",
];

/// Snapshot of the base revision used so working-tree weakenings cannot hide findings.
#[derive(Debug, Clone)]
pub struct BaseSnapshot {
    pub config: Config,
    pub baseline: Option<BaselineFile>,
    pub config_git_path: String,
    pub baseline_git_path: String,
    git_root: PathBuf,
    base_ref: String,
    staged: bool,
}

/// Load `.keenrule.toml` / baseline from `base_ref` when the scan is inside a git repo.
pub fn load_base_snapshot(
    root: &Path,
    base_ref: &str,
    staged: bool,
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
        .unwrap_or_else(|| ".keenrule-baseline.json".to_string());
    let baseline_git_path = to_git_path(root, &git_root, &baseline_rel);
    let baseline = git::file_at_ref(&git_root, base_ref, &baseline_git_path)
        .and_then(|raw| serde_json::from_str(&raw).ok());

    Some(BaseSnapshot {
        config,
        baseline,
        config_git_path,
        baseline_git_path,
        git_root,
        base_ref: base_ref.to_string(),
        staged,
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
    out.checks.type_escape = base.checks.type_escape || current.checks.type_escape;
    out.checks.swallowed_errors = base.checks.swallowed_errors || current.checks.swallowed_errors;
    out.checks.over_mocking = base.checks.over_mocking || current.checks.over_mocking;
    out.checks.diff_size = base.checks.diff_size || current.checks.diff_size;
    out.checks.strictness_weakening =
        base.checks.strictness_weakening || current.checks.strictness_weakening;
    out.checks.unvalidated_parse = base.checks.unvalidated_parse || current.checks.unvalidated_parse;
    let base_cap = effective_max_diff_lines(base.checks.max_diff_lines);
    let curr_cap = effective_max_diff_lines(current.checks.max_diff_lines);
    if curr_cap > base_cap {
        // Raising the size cap (including resetting to 0/default) is a weakening; keep the stricter base threshold.
        out.checks.max_diff_lines = base_cap;
    }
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
    out.pretool.allow = current
        .pretool
        .allow
        .iter()
        .filter(|entry| {
            let norm = entry.trim().to_ascii_lowercase();
            base.pretool
                .allow
                .iter()
                .any(|b| b.trim().to_ascii_lowercase() == norm)
        })
        .cloned()
        .collect();
    out.policy = enforcement_policy(&base.policy, &current.policy);
    // Keep base framework/custom-language recognition so new entrypoints cannot hide KEEN006.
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
    snapshot: &BaseSnapshot,
    current_cfg: &Config,
    changes: &[FileChange],
    findings: &[Finding],
    supabase_ctx: &SupabaseContext,
    cached_added_lines: &mut Option<HashMap<String, BTreeSet<usize>>>,
) -> Vec<Finding> {
    let mut out = Vec::new();
    out.extend(diff_config(
        &snapshot.config,
        current_cfg,
        &snapshot.config_git_path,
    ));
    out.extend(diff_baseline(
        &snapshot.git_root,
        snapshot.staged,
        root,
        snapshot,
        changes,
        findings,
    ));
    out.extend(diff_ignores_and_hooks(
        root,
        &snapshot.git_root,
        &snapshot.base_ref,
        snapshot.staged,
        changes,
        supabase_ctx,
        cached_added_lines,
    ));
    out
}

pub fn apply_keen010_level(findings: &mut Vec<Finding>, base_policy: &PolicyConfig) {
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
            // Keep warning-level KEEN010 findings (ordinary inline suppressions) as warnings.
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
        (
            "type_escape",
            base.checks.type_escape,
            current.checks.type_escape,
        ),
        (
            "swallowed_errors",
            base.checks.swallowed_errors,
            current.checks.swallowed_errors,
        ),
        (
            "over_mocking",
            base.checks.over_mocking,
            current.checks.over_mocking,
        ),
        ("diff_size", base.checks.diff_size, current.checks.diff_size),
        (
            "strictness_weakening",
            base.checks.strictness_weakening,
            current.checks.strictness_weakening,
        ),
        (
            "unvalidated_parse",
            base.checks.unvalidated_parse,
            current.checks.unvalidated_parse,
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

    let base_cap = effective_max_diff_lines(base.checks.max_diff_lines);
    let curr_cap = effective_max_diff_lines(current.checks.max_diff_lines);
    if curr_cap > base_cap {
        findings.push(finding(
            config_path,
            1,
            "max-diff-lines-raised",
            format!(
                "Check threshold `checks.max_diff_lines` was raised from {base_cap} to {curr_cap}"
            ),
            format!(
                "Keep `checks.max_diff_lines <= {base_cap}` or land the threshold change on the base branch after review."
            ),
            Severity::Error,
        ));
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

    let mut base_pretool_allow: BTreeSet<String> = base
        .pretool
        .allow
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    for entry in &current.pretool.allow {
        let trimmed = entry.trim();
        let norm = trimmed.to_ascii_lowercase();
        if !norm.is_empty() && base_pretool_allow.insert(norm.clone()) {
            findings.push(finding(
                config_path,
                1,
                &format!("pretool-allow-added:{norm}"),
                format!(
                    "New `[pretool].allow` entry `{trimmed}` added to `{config_path}` weakens destructive-command protection"
                ),
                format!(
                    "Remove `{trimmed}` from `[pretool].allow` in `{config_path}`, or land the opt-out on the base branch after human review."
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
        .unwrap_or(".keenrule-baseline.json");
    let current_baseline = current
        .policy
        .baseline_file
        .as_deref()
        .unwrap_or(".keenrule-baseline.json");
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
        if !override_downgrades(base, ov) {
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
                if override_expanded(base, prev, ov) {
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
            "Restore a valid `.keenrule-baseline.json` produced by `keenrule baseline`.".to_string(),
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
                "Remove the new baseline entry and fix the underlying finding. Run `keenrule baseline` only on a clean tree of legacy debt.".to_string(),
                Severity::Error,
            ));
        }
    }

    out
}

#[derive(Clone, Copy, Default)]
struct MigrationScope<'a> {
    old: Option<&'a str>,
    added: Option<&'a BTreeSet<usize>>,
}

fn diff_ignores_and_hooks(
    root: &Path,
    git_root: &Path,
    base_ref: &str,
    staged: bool,
    changes: &[FileChange],
    supabase_ctx: &SupabaseContext,
    cached_added_lines: &mut Option<HashMap<String, BTreeSet<usize>>>,
) -> Vec<Finding> {
    let has_modified_migration = changes.iter().any(|ch| {
        if !matches!(ch.status, FileStatus::Modified | FileStatus::Renamed { .. }) {
            return false;
        }
        let rel = git_path_to_root(root, git_root, &ch.path.replace('\\', "/"));
        if !exposure::is_sql_migration_path(&rel) {
            return false;
        }
        match &ch.status {
            FileStatus::Renamed { old_path } => {
                let old_rel = git_path_to_root(root, git_root, &old_path.replace('\\', "/"));
                exposure::is_sql_migration_path(&old_rel)
            }
            _ => true,
        }
    });
    let added_map = has_modified_migration.then(|| {
        &*cached_added_lines.get_or_insert_with(|| git::added_line_map(git_root, base_ref, staged))
    });
    let empty_added = BTreeSet::new();

    let mut findings = Vec::new();
    for ch in changes {
        let git_path = ch.path.replace('\\', "/");
        let rel = git_path_to_root(root, git_root, &git_path);
        match &ch.status {
            FileStatus::Deleted => {
                if is_hook_or_workflow_path(&git_path)
                    && let Some(old) = git::file_at_ref(git_root, base_ref, &git_path)
                    && file_runs_keenrule(&git_path, &old)
                {
                    findings.push(finding(
                        &rel,
                        1,
                        "keenrule-runner-deleted",
                        format!("Keenrule runner `{rel}` was deleted"),
                        format!("Restore `{rel}` so Keenrule continues to run in hooks or CI."),
                        Severity::Error,
                    ));
                }
            }
            FileStatus::Added => {
                if let Some(new) = read_current(root, git_root, staged, &git_path) {
                    findings.extend(scan_new_suppressions_with_scope(
                        &rel,
                        "",
                        &new,
                        supabase_ctx,
                        MigrationScope::default(),
                    ));
                    findings.extend(scan_added_runner(&rel, &new));
                }
            }
            FileStatus::Modified | FileStatus::Renamed { .. } => {
                let old_path = match &ch.status {
                    FileStatus::Renamed { old_path } => old_path.replace('\\', "/"),
                    _ => git_path.clone(),
                };
                let old_rel = git_path_to_root(root, git_root, &old_path);
                let old = git::file_at_ref(git_root, base_ref, &old_path).unwrap_or_default();
                let new = read_current(root, git_root, staged, &git_path).unwrap_or_default();
                let renamed_into_migration = matches!(ch.status, FileStatus::Renamed { .. })
                    && !exposure::is_sql_migration_path(&old_rel);
                let scope = if renamed_into_migration {
                    MigrationScope::default()
                } else {
                    let added = added_map
                        .and_then(|m| m.get(&git_path).or_else(|| m.get(&rel)))
                        .unwrap_or(&empty_added);
                    MigrationScope {
                        old: Some(old.as_str()),
                        added: Some(added),
                    }
                };
                findings.extend(scan_new_suppressions_with_scope(
                    &rel,
                    &old,
                    &new,
                    supabase_ctx,
                    scope,
                ));
                if matches!(ch.status, FileStatus::Renamed { .. })
                    && is_hook_or_workflow_path(&old_path)
                    && file_runs_keenrule(&old_path, &old)
                    && !(is_hook_or_workflow_path(&git_path) && file_runs_keenrule(&git_path, &new))
                {
                    findings.push(finding(
                        &rel,
                        1,
                        "keenrule-runner-removed",
                        format!("Keenrule runner `{old_path}` was renamed away from a watched hook/CI path"),
                        format!("Keep the Keenrule runner at `{old_path}`, or restore an equivalent hook/CI invocation."),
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

/// Return 0-based line indices in `new` whose inline ignore markers were newly added
/// relative to `old`, using per-line multiset counts + neighbor context so duplicating a
/// standalone inline ignore comment line still reveals the newly inserted line.
fn new_ignore_line_indices(old: &str, new: &str) -> Vec<usize> {
    let new_lines: Vec<&str> = new.lines().collect();
    let new_ignores: Vec<usize> = new_lines
        .iter()
        .enumerate()
        .filter_map(|(i, l)| secrets::has_inline_ignore(l).then_some(i))
        .collect();
    if new_ignores.is_empty() {
        return Vec::new();
    }

    type LineNeighbors<'a> = (Option<&'a str>, Option<&'a str>);
    let old_lines: Vec<&str> = old.lines().collect();
    let mut old_by_text: HashMap<&str, Vec<LineNeighbors<'_>>> = HashMap::new();
    for (i, &line) in old_lines.iter().enumerate() {
        if secrets::has_inline_ignore(line) {
            let prev = i.checked_sub(1).and_then(|p| old_lines.get(p).copied());
            let next = old_lines.get(i + 1).copied();
            old_by_text.entry(line).or_default().push((prev, next));
        }
    }

    let mut kept = vec![false; new_ignores.len()];
    for pass in 0..3 {
        for (slot, &ni) in new_ignores.iter().enumerate() {
            if kept[slot] {
                continue;
            }
            let line = new_lines[ni];
            let Some(pool) = old_by_text.get_mut(line) else {
                continue;
            };
            let prev = ni.checked_sub(1).and_then(|p| new_lines.get(p).copied());
            let next = new_lines.get(ni + 1).copied();
            let matched_pos = match pass {
                0 => pool.iter().position(|&(op, on)| op == prev && on == next),
                1 => pool.iter().position(|&(op, on)| {
                    (op.is_some() && op == prev) || (on.is_some() && on == next)
                }),
                _ => (!pool.is_empty()).then_some(0),
            };
            if let Some(pos) = matched_pos {
                pool.swap_remove(pos);
                kept[slot] = true;
            }
        }
    }

    new_ignores
        .into_iter()
        .enumerate()
        .filter_map(|(slot, ni)| (!kept[slot]).then_some(ni))
        .collect()
}

/// Strip newly added inline ignore markers that were not present on the same line at base so a
/// suppression cannot hide KEEN007/KEEN008/KEEN011 findings in the same diff.
pub fn reveal_new_suppressions(old: &str, new: &str) -> String {
    let new_indices: HashSet<usize> = new_ignore_line_indices(old, new).into_iter().collect();
    if new_indices.is_empty() {
        return new.to_string();
    }
    new.lines()
        .enumerate()
        .map(|(idx, line)| {
            if new_indices.contains(&idx) {
                strip_keenrule_ignore_token(line)
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn strip_keenrule_ignore_token(line: &str) -> String {
    const NEEDLE: &str = "keenrule:ignore";
    let lower = line.to_ascii_lowercase();
    let mut out = String::with_capacity(line.len());
    let mut last = 0;
    let mut search = 0;
    while let Some(pos) = lower[search..].find(NEEDLE) {
        let start = search + pos;
        out.push_str(&line[last..start]);
        last = start + NEEDLE.len();
        search = last;
    }
    out.push_str(&line[last..]);
    out
}

fn strip_ignore_indices(lines: &[&str], indices: &HashSet<usize>, keep_idx: Option<usize>) -> String {
    lines
        .iter()
        .enumerate()
        .map(|(idx, &line)| {
            if indices.contains(&idx) && keep_idx != Some(idx) {
                strip_keenrule_ignore_token(line)
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn sensitive_finding_counts(
    rel_path: &str,
    content: &str,
    supabase_ctx: &SupabaseContext,
    scope: MigrationScope<'_>,
) -> (usize, usize, usize) {
    let secret_count = secrets::scan_secrets(rel_path, content, None).len();
    let ci_count = if ci_sec::is_ci_or_container_path(rel_path) {
        ci_sec::scan_ci_and_containers(rel_path, content).len()
    } else {
        0
    };
    let exposure_count = if exposure::is_exposure_scan_path(rel_path) {
        exposure::scan_exposure_with_schemas(
            rel_path,
            content,
            supabase_ctx.is_supabase,
            &supabase_ctx.exposed_schemas,
        )
        .len()
            + exposure::scan_destructive_sql_migrations_diff(
                rel_path,
                scope.old,
                content,
                scope.added,
            )
            .len()
    } else {
        0
    };
    (secret_count, ci_count, exposure_count)
}

fn suppress_sensitive_finding(
    rel_path: &str,
    line_no: usize,
    hid_secret: bool,
    hid_ci: bool,
) -> Finding {
    finding(
        rel_path,
        line_no,
        "suppress-sensitive",
        format!(
            "New `keenrule:ignore` on {rel_path}:{line_no} suppresses a {} finding",
            if hid_secret {
                "KEEN007 secret"
            } else if hid_ci {
                "KEEN008 CI/container"
            } else {
                "KEEN011 backend-exposure"
            }
        ),
        "Remove `keenrule:ignore` and fix the secret, CI, or backend-exposure issue. Inline suppressions cannot hide KEEN007/KEEN008/KEEN011 in the same diff.".to_string(),
        Severity::Error,
    )
}

fn suppress_added_finding(rel_path: &str, line_no: usize) -> Finding {
    finding(
        rel_path,
        line_no,
        "suppress-added",
        format!("New `keenrule:ignore` suppression added at {rel_path}:{line_no}"),
        "Confirm the suppression is a reviewed false-positive waiver (KEEN006 dynamic entrypoint). Do not use `keenrule:ignore` to silence secrets or CI findings.".to_string(),
        Severity::Warning,
    )
}

#[cfg(test)]
fn scan_new_suppressions(
    rel_path: &str,
    old: &str,
    new: &str,
    supabase_ctx: &SupabaseContext,
) -> Vec<Finding> {
    scan_new_suppressions_with_scope(
        rel_path,
        old,
        new,
        supabase_ctx,
        MigrationScope {
            old: (!old.is_empty()).then_some(old),
            added: None,
        },
    )
}

fn scan_new_suppressions_with_scope(
    rel_path: &str,
    old: &str,
    new: &str,
    supabase_ctx: &SupabaseContext,
    scope: MigrationScope<'_>,
) -> Vec<Finding> {
    let new_indices = new_ignore_line_indices(old, new);
    if new_indices.is_empty() {
        return Vec::new();
    }

    let new_lines: Vec<&str> = new.lines().collect();
    let new_set: HashSet<usize> = new_indices.iter().copied().collect();
    let all_new_stripped = strip_ignore_indices(&new_lines, &new_set, None);

    let (base_s, base_c, base_e) = sensitive_finding_counts(rel_path, new, supabase_ctx, scope);
    let (all_s, all_c, all_e) =
        sensitive_finding_counts(rel_path, &all_new_stripped, supabase_ctx, scope);
    let hid_secret = all_s > base_s;
    let hid_ci = all_c > base_c;
    let hid_exposure = all_e > base_e;

    if !(hid_secret || hid_ci || hid_exposure) {
        return new_indices
            .into_iter()
            .map(|idx| suppress_added_finding(rel_path, idx + 1))
            .collect();
    }

    if new_indices.len() == 1 || new_indices.len() > 32 {
        return new_indices
            .into_iter()
            .map(|idx| suppress_sensitive_finding(rel_path, idx + 1, hid_secret, hid_ci))
            .collect();
    }

    // Multiple new ignore lines in one file: attribute each line by restoring only that
    // line's ignore marker and checking whether any sensitive finding disappears.
    let mut findings = Vec::with_capacity(new_indices.len());
    let mut any_sensitive = false;
    for &idx in &new_indices {
        let with_one = strip_ignore_indices(&new_lines, &new_set, Some(idx));
        let (one_s, one_c, one_e) =
            sensitive_finding_counts(rel_path, &with_one, supabase_ctx, scope);
        let s = one_s < all_s;
        let c = one_c < all_c;
        let e = one_e < all_e;
        if s || c || e {
            any_sensitive = true;
            findings.push(suppress_sensitive_finding(rel_path, idx + 1, s, c));
        } else {
            findings.push(suppress_added_finding(rel_path, idx + 1));
        }
    }
    if !any_sensitive {
        return new_indices
            .into_iter()
            .map(|idx| suppress_sensitive_finding(rel_path, idx + 1, hid_secret, hid_ci))
            .collect();
    }
    findings
}

const REAL_HOOK_EVENTS: &[&str] = &[
    "Stop",
    "stop",
    "AfterAgent",
    "agentStop",
    "PreToolUse",
    "beforeShellExecution",
    "BeforeTool",
    "preToolUse",
    "sessionStart",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeenruleHookKind {
    HookStop,
    HookPretool,
    KeenruleCheck,
}

#[derive(Debug, Clone)]
struct HookEntry {
    event_key: String,
    field: &'static str,
    kind: KeenruleHookKind,
    matcher: Option<String>,
    command: String,
    fail_closed: bool,
    command_weakened: bool,
}

fn scan_added_runner(rel_path: &str, new: &str) -> Vec<Finding> {
    if !is_hook_or_workflow_path(rel_path) {
        return Vec::new();
    }
    let mut findings = Vec::new();
    if is_claude_settings_path(rel_path) && has_disable_all_hooks(new) {
        findings.push(finding(
            rel_path,
            first_line_containing(new, "disableAllHooks").unwrap_or(1),
            "hooks-disabled",
            format!("`disableAllHooks: true` was enabled in `{rel_path}`"),
            format!(
                "Remove `\"disableAllHooks\": true` from `{rel_path}` so Keenrule hooks still execute."
            ),
            Severity::Error,
        ));
    }
    if is_hook_path(rel_path) {
        for entry in extract_hook_entries(rel_path, new) {
            if entry.command_weakened {
                findings.push(finding(
                    rel_path,
                    first_line_containing(new, &entry.command).unwrap_or(1),
                    "keenrule-runner-weakened",
                    format!("Keenrule command weakened in `{rel_path}`: `{}`", entry.command),
                    "Restore a blocking Keenrule hook command without `--skip`, `--only`, `|| true`, or exit-status masking.".to_string(),
                    Severity::Error,
                ));
            }
        }
        return findings;
    }
    if !file_runs_keenrule(rel_path, new) {
        return findings;
    }
    for cmd in keenrule_commands(new) {
        if command_is_weakened(&cmd) {
            findings.push(finding(
                rel_path,
                first_line_containing(new, &cmd).unwrap_or(1),
                "keenrule-runner-weakened",
                format!("Keenrule command weakened in `{rel_path}`: `{cmd}`"),
                "Restore a blocking `keenrule check` invocation without `--skip`, `--only`, `|| true`, or `fail-on-error: false`.".to_string(),
                Severity::Error,
            ));
        }
    }
    findings
}

fn scan_runner_weakening(rel_path: &str, old: &str, new: &str) -> Vec<Finding> {
    if !is_hook_or_workflow_path(rel_path) {
        return Vec::new();
    }

    let mut findings = Vec::new();
    if is_claude_settings_path(rel_path)
        && !has_disable_all_hooks(old)
        && has_disable_all_hooks(new)
    {
        findings.push(finding(
            rel_path,
            first_line_containing(new, "disableAllHooks").unwrap_or(1),
            "hooks-disabled",
            format!("`disableAllHooks: true` was enabled in `{rel_path}`"),
            format!(
                "Remove `\"disableAllHooks\": true` from `{rel_path}` so Keenrule hooks still execute."
            ),
            Severity::Error,
        ));
    }

    if is_hook_path(rel_path) {
        let old_entries = extract_hook_entries(rel_path, old);
        if old_entries.is_empty() {
            return findings;
        }
        let new_entries = extract_hook_entries(rel_path, new);
        for old_e in &old_entries {
            let candidates: Vec<&HookEntry> = new_entries
                .iter()
                .filter(|n| {
                    n.event_key == old_e.event_key
                        && n.kind == old_e.kind
                        && n.field == old_e.field
                })
                .collect();
            if candidates.is_empty() {
                let (symbol, message, fix) = match old_e.kind {
                    KeenruleHookKind::HookPretool => (
                        "keenrule-pretool-removed",
                        format!(
                            "Destructive-command / pre-tool Keenrule hook under `{}` was removed or neutered in `{rel_path}`",
                            old_e.event_key
                        ),
                        format!(
                            "Restore `keenrule hook-pretool` under `{}` in `{rel_path}` so dangerous shell commands still ask for human approval.",
                            old_e.event_key
                        ),
                    ),
                    KeenruleHookKind::HookStop | KeenruleHookKind::KeenruleCheck => (
                        "keenrule-runner-removed",
                        format!(
                            "Keenrule hook under `{}` was removed or neutered in `{rel_path}`",
                            old_e.event_key
                        ),
                        format!(
                            "Restore the active Keenrule hook under `{}` in `{rel_path}`.",
                            old_e.event_key
                        ),
                    ),
                };
                findings.push(finding(
                    rel_path,
                    first_line_containing(old, &old_e.event_key).unwrap_or(1),
                    symbol,
                    message,
                    fix,
                    Severity::Error,
                ));
                continue;
            }

            let intact = candidates.iter().any(|cand| {
                let cmd_bad = cand.command_weakened && !old_e.command_weakened;
                let matcher_bad = matcher_weakened(
                    old_e.kind,
                    old_e.matcher.as_deref(),
                    cand.matcher.as_deref(),
                );
                let fail_closed_bad = old_e.fail_closed && !cand.fail_closed;
                !cmd_bad && !matcher_bad && !fail_closed_bad
            });
            if intact {
                continue;
            }

            let cand = candidates[0];
            if cand.command_weakened && !old_e.command_weakened {
                findings.push(finding(
                    rel_path,
                    first_line_containing(new, &cand.command).unwrap_or(1),
                    "keenrule-runner-weakened",
                    format!(
                        "Keenrule hook command weakened in `{rel_path}`: `{}`",
                        cand.command
                    ),
                    "Restore a blocking Keenrule hook command without `--skip`, `--only`, `|| true`, or exit-status masking.".to_string(),
                    Severity::Error,
                ));
            }
            if matcher_weakened(
                old_e.kind,
                old_e.matcher.as_deref(),
                cand.matcher.as_deref(),
            ) {
                let needle = cand.matcher.as_deref().unwrap_or(&cand.event_key);
                findings.push(finding(
                    rel_path,
                    first_line_containing(new, needle).unwrap_or(1),
                    "keenrule-runner-weakened",
                    format!(
                        "Keenrule hook matcher under `{}` was narrowed in `{rel_path}` and no longer matches shell tools",
                        old_e.event_key
                    ),
                    format!(
                        "Restore the original `matcher` (or remove the narrowed `matcher`) under `{}` in `{rel_path}`.",
                        old_e.event_key
                    ),
                    Severity::Error,
                ));
            }
            if old_e.fail_closed && !cand.fail_closed {
                findings.push(finding(
                    rel_path,
                    first_line_containing(new, "failClosed")
                        .or_else(|| first_line_containing(new, &cand.event_key))
                        .unwrap_or(1),
                    "keenrule-runner-weakened",
                    format!(
                        "Keenrule hook under `{}` dropped `\"failClosed\": true` in `{rel_path}`",
                        old_e.event_key
                    ),
                    format!(
                        "Keep `\"failClosed\": true` on the Keenrule hook under `{}` in `{rel_path}`.",
                        old_e.event_key
                    ),
                    Severity::Error,
                ));
            }
        }
        return findings;
    }

    if !file_runs_keenrule(rel_path, old) {
        return findings;
    }

    if !file_runs_keenrule(rel_path, new) {
        findings.push(finding(
            rel_path,
            1,
            "keenrule-runner-removed",
            format!("Keenrule invocation was removed from `{rel_path}`"),
            format!("Restore the Keenrule hook or CI step in `{rel_path}`."),
            Severity::Error,
        ));
        return findings;
    }

    let old_cmds = keenrule_commands(old);
    let new_cmds = keenrule_commands(new);
    for cmd in &new_cmds {
        if command_is_weakened(cmd) && !old_cmds.iter().any(|o| o == cmd) {
            findings.push(finding(
                rel_path,
                first_line_containing(new, cmd).unwrap_or(1),
                "keenrule-runner-weakened",
                format!("Keenrule command weakened in `{rel_path}`: `{cmd}`"),
                "Restore a blocking `keenrule check` invocation without `--skip`, `--only`, `|| true`, or `fail-on-error: false`.".to_string(),
                Severity::Error,
            ));
        }
    }

    if newly_added_false_guard(old, new) {
        findings.push(finding(
            rel_path,
            1,
            "keenrule-runner-disabled",
            format!("Keenrule runner `{rel_path}` gained a disable guard (`if: false` or equivalent)"),
            format!("Remove the disable guard so `{rel_path}` still runs Keenrule on pull requests."),
            Severity::Error,
        ));
    }

    findings
}

fn parse_jsonc(content: &str) -> Option<Value> {
    if content.trim().is_empty() {
        return None;
    }
    serde_json::from_str::<Value>(content)
        .ok()
        .or_else(|| serde_json::from_str::<Value>(&crate::agent_cfg::strip_jsonc(content)).ok())
}

fn has_disable_all_hooks(content: &str) -> bool {
    fn value_disables_hooks(val: &Value) -> bool {
        match val {
            Value::Object(map) => {
                if map.get("disableAllHooks").and_then(Value::as_bool) == Some(true) {
                    return true;
                }
                map.values().any(value_disables_hooks)
            }
            Value::Array(items) => items.iter().any(value_disables_hooks),
            _ => false,
        }
    }
    parse_jsonc(content).is_some_and(|v| value_disables_hooks(&v))
}

fn extract_hook_entries(rel_path: &str, content: &str) -> Vec<HookEntry> {
    let Some(Value::Object(root)) = parse_jsonc(content) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let lower = rel_path.replace('\\', "/").to_ascii_lowercase();
    let is_antigravity = lower == ".agents/hooks.json" || lower.ends_with("/.agents/hooks.json");
    let is_grok = lower.starts_with(".grok/hooks/") || lower.contains("/.grok/hooks/");

    if let Some(Value::Object(hooks_map)) = root.get("hooks") {
        collect_entries_from_event_map(hooks_map, &mut out);
    } else if is_grok {
        // Legacy Grok hook files place event keys directly at the root object.
        collect_entries_from_event_map(&root, &mut out);
    }

    if is_antigravity {
        // Antigravity `.agents/hooks.json` nests event maps under named top-level keys (e.g. `keenrule-guardrail`).
        for (k, v) in &root {
            if k != "hooks"
                && !k.starts_with('_')
                && let Value::Object(group_map) = v
            {
                collect_entries_from_event_map(group_map, &mut out);
            }
        }
    }

    out
}

fn collect_entries_from_event_map(
    events_map: &serde_json::Map<String, Value>,
    out: &mut Vec<HookEntry>,
) {
    for (event_key, val) in events_map {
        if !REAL_HOOK_EVENTS.contains(&event_key.as_str()) {
            continue;
        }
        let Some(items) = val.as_array() else {
            continue;
        };
        for item in items {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let group_matcher = obj.get("matcher").and_then(Value::as_str);
            let group_fail_closed = obj
                .get("failClosed")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if let Some(nested) = obj.get("hooks").and_then(Value::as_array) {
                for inner in nested {
                    if let Some(inner_obj) = inner.as_object() {
                        collect_entries_from_hook_obj(
                            event_key,
                            group_matcher,
                            group_fail_closed,
                            inner_obj,
                            out,
                        );
                    }
                }
            } else {
                collect_entries_from_hook_obj(event_key, None, false, obj, out);
            }
        }
    }
}

fn collect_entries_from_hook_obj(
    event_key: &str,
    group_matcher: Option<&str>,
    group_fail_closed: bool,
    obj: &serde_json::Map<String, Value>,
    out: &mut Vec<HookEntry>,
) {
    let matcher = obj
        .get("matcher")
        .and_then(Value::as_str)
        .or(group_matcher)
        .map(str::to_string);
    let fail_closed = obj
        .get("failClosed")
        .and_then(Value::as_bool)
        .unwrap_or(group_fail_closed);
    for field in ["command", "bash", "powershell"] {
        let Some(cmd) = obj.get(field).and_then(Value::as_str) else {
            continue;
        };
        let Some(kind) = command_executes_keenrule(cmd) else {
            continue;
        };
        out.push(HookEntry {
            event_key: event_key.to_string(),
            field,
            kind,
            matcher: matcher.clone(),
            command: cmd.to_string(),
            fail_closed,
            command_weakened: command_is_weakened(cmd),
        });
    }
}

fn command_executes_keenrule(cmd: &str) -> Option<KeenruleHookKind> {
    command_executes_keenrule_depth(cmd, 0)
}

fn command_executes_keenrule_depth(cmd: &str, depth: usize) -> Option<KeenruleHookKind> {
    if depth > 2 {
        return None;
    }
    for stmt in crate::destructive::parse_shell_commands(cmd, depth) {
        if let Some(kind) = argv_executes_keenrule(&stmt, depth) {
            return Some(kind);
        }
        // PowerShell `if (...) { keenrule ... }` keeps `{ ... }` tokens inside one command vector.
        if stmt.first().is_some_and(|t| {
            matches!(
                t.to_ascii_lowercase().as_str(),
                "if" | "else" | "elseif" | "try"
            )
        }) {
            for segment in stmt.split(|t| t == "{" || t == "}") {
                if let Some(kind) = argv_executes_keenrule(segment, depth) {
                    return Some(kind);
                }
            }
        }
    }
    None
}

fn argv_executes_keenrule(stmt: &[String], depth: usize) -> Option<KeenruleHookKind> {
    let (exe, args) = crate::destructive::unwrap_shell_command(stmt)?;
    if exe == "keenrule" {
        return match args.first().map(String::as_str) {
            Some("hook-stop" | "hook-antigravity-stop") => Some(KeenruleHookKind::HookStop),
            Some("hook-pretool") => Some(KeenruleHookKind::HookPretool),
            Some("check") => Some(KeenruleHookKind::KeenruleCheck),
            _ => None,
        };
    }
    if let Some(inline) = crate::destructive::extract_inline_shell(&exe, args) {
        return command_executes_keenrule_depth(inline, depth + 1);
    }
    None
}

fn matcher_weakened(kind: KeenruleHookKind, old_m: Option<&str>, new_m: Option<&str>) -> bool {
    let is_wild = |m: Option<&str>| {
        m.map(str::trim)
            .is_none_or(|s| s.is_empty() || matches!(s, "*" | ".*" | ".+"))
    };
    if is_wild(new_m) {
        return false;
    }
    if kind == KeenruleHookKind::HookStop {
        return is_wild(old_m) || old_m != new_m;
    }
    let new_str = new_m.unwrap_or("").trim();
    let matches_tool = |m: &str, tool: &str| -> bool {
        if m.split('|').any(|alt| alt.trim().eq_ignore_ascii_case(tool)) {
            return true;
        }
        regex::Regex::new(&format!("^(?:{m})$")).is_ok_and(|re| re.is_match(tool))
    };
    const SHELL_TOOLS: &[&str] = &[
        "Bash",
        "PowerShell",
        "shell",
        "exec_command",
        "run_terminal_command",
        "run_shell_command",
        "Shell",
    ];
    if is_wild(old_m) {
        return !SHELL_TOOLS.iter().any(|t| matches_tool(new_str, t));
    }
    let old_str = old_m.unwrap_or("").trim();
    let old_covered_any = SHELL_TOOLS.iter().any(|t| matches_tool(old_str, t));
    if !old_covered_any {
        return false;
    }
    SHELL_TOOLS
        .iter()
        .any(|t| matches_tool(old_str, t) && !matches_tool(new_str, t))
}

fn file_runs_keenrule(path: &str, content: &str) -> bool {
    if is_hook_path(path) {
        return !extract_hook_entries(path, content).is_empty();
    }
    KEENRULE_WORKFLOW_MARKERS
        .iter()
        .any(|m| content.to_ascii_lowercase().contains(m))
}

fn is_hook_or_workflow_path(path: &str) -> bool {
    is_hook_path(path) || is_workflow_path(path)
}

fn is_claude_settings_path(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    lower == ".claude/settings.json"
        || lower.ends_with("/.claude/settings.json")
        || lower == ".claude/settings.local.json"
        || lower.ends_with("/.claude/settings.local.json")
}

fn is_hook_path(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    const EXACT_PATHS: &[&str] = &[
        ".agents/hooks.json",
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".cursor/hooks.json",
        ".codex/hooks.json",
        ".gemini/settings.json",
    ];
    if EXACT_PATHS
        .iter()
        .any(|ep| lower == *ep || lower.ends_with(&format!("/{ep}")))
    {
        return true;
    }
    lower.ends_with(".json")
        && (lower.starts_with(".grok/hooks/")
            || lower.contains("/.grok/hooks/")
            || lower.starts_with(".github/hooks/")
            || lower.contains("/.github/hooks/"))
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
        || p == "templates/keenrule.yml"
        || p == "templates/keenrule.gitlab-ci.yml"
        || p.ends_with("/templates/keenrule.yml")
        || p.ends_with("/templates/keenrule.gitlab-ci.yml")
        || p.ends_with("copilot-setup-steps.yml")
}

fn keenrule_commands(content: &str) -> Vec<String> {
    let mut cmds = Vec::new();
    if let Ok(json) = serde_json::from_str::<Value>(content) {
        collect_json_strings(&json, &mut cmds);
        cmds.retain(|s| s.contains("keenrule"));
        if !cmds.is_empty() {
            return cmds;
        }
    }
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.contains("keenrule check")
            || trimmed.contains("keenrule hook-")
            || trimmed.contains("michaelbrewer/keenrule")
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

fn short_circuit_bypass_regex() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(
            r#"(?i)(?:^|[;&|(\s'"])(?:true\s*\|\||:\s*\|\||false\s*&&|if\s+(?:!\s*true\b|false\b|\(\s*\$false\s*\)))"#,
        )
        .expect("short-circuit bypass regex must compile")
    })
}

fn command_is_weakened(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    let trimmed = lower.trim_start();
    lower.contains("--skip")
        || lower.contains("--only")
        || lower.contains("|| true")
        || lower.contains("|| :")
        || lower.contains("|| exit 0")
        || lower.contains("; true")
        || lower.contains(";true")
        || lower.contains("; :")
        || lower.contains("; exit 0")
        || lower.contains("false &&")
        || trimmed.starts_with("exit 0;")
        || trimmed.starts_with("exit 0 ")
        || lower.contains("fail-on-error: false")
        || lower.contains("fail-on-error:false")
        || (lower.contains("fail_on_error") && lower.contains("false"))
        || short_circuit_bypass_regex().is_match(cmd)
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
    new_count > old_count && file_runs_keenrule("", new)
}

fn effective_max_diff_lines(n: usize) -> usize {
    if n == 0 {
        crate::diff_size::DEFAULT_MAX_DIFF_LINES
    } else {
        n
    }
}

fn default_rule_level(key: &str) -> RuleLevel {
    if crate::policy::is_default_warn_rule(key) {
        RuleLevel::Warn
    } else {
        RuleLevel::Error
    }
}

fn lookup_level(rules: &BTreeMap<String, RuleLevel>, key: &str) -> RuleLevel {
    rules
        .get(key)
        .copied()
        .unwrap_or_else(|| default_rule_level(key))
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

fn override_downgrades(base: &PolicyConfig, ov: &PolicyOverride) -> bool {
    ov.rules
        .iter()
        .any(|(rule, lvl)| rule_rank(*lvl) < rule_rank(lookup_level(&base.rules, rule)))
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
        Some(prev) => !override_expanded(base, prev, current),
        None => !override_downgrades(base, current),
    }
}

fn override_expanded(
    base: &PolicyConfig,
    prev: &PolicyOverride,
    current: &PolicyOverride,
) -> bool {
    for (rule, level) in &current.rules {
        let before = prev
            .rules
            .get(rule)
            .copied()
            .unwrap_or_else(|| lookup_level(&base.rules, rule));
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
    let local = root.join(".keenrule.toml");
    if local.exists() {
        to_git_path(root, git_root, ".keenrule.toml")
    } else {
        ".keenrule.toml".to_string()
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
        docs_url: None,
    }
}

/// Load the working-tree (or staged) config from the same path Keenrule normally uses.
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
        let local = root.join(".keenrule.toml");
        if local.exists() {
            local
        } else if let Some(gr) = git_root {
            gr.join(".keenrule.toml")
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
        .unwrap_or_else(|| root.join(".keenrule-baseline.json"));
    if staged && let Some(gr) = git::repo_root(root) {
        let git_path = to_git_path(
            root,
            &gr,
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(".keenrule-baseline.json"),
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

    fn default_supabase_ctx() -> SupabaseContext {
        SupabaseContext {
            is_supabase: false,
            exposed_schemas: vec!["public".to_string()],
        }
    }

    #[test]
    fn disabling_checks_and_adding_ignores_are_weakenings() {
        let base = cfg_from("[checks]\nno_secrets = true\n");
        let current = cfg_from("ignore = [\"src/\"]\n[checks]\nno_secrets = false\n");
        let findings = diff_config(&base, &current, ".keenrule.toml");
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
        assert!(diff_config(&base, &current, ".keenrule.toml").is_empty());
    }

    #[test]
    fn tightening_policy_is_not_flagged() {
        let base = cfg_from("[policy.rules]\ndead-code = \"warn\"\n");
        let current =
            cfg_from("[policy.rules]\ndead-code = \"error\"\n[checks]\nno_secrets = true\n");
        assert!(diff_config(&base, &current, ".keenrule.toml").is_empty());
    }

    #[test]
    fn policy_downgrade_and_new_waiver_are_flagged() {
        let base = Config::default();
        let current = cfg_from(
            "[policy.rules]\nKEEN007 = \"off\"\n\n[[policy.overrides]]\npaths = [\"legacy/**\"]\nexpires = \"2027-01-01\"\n[policy.overrides.rules]\ndead-code = \"off\"\n",
        );
        let findings = diff_config(&base, &current, ".keenrule.toml");
        let symbols: Vec<_> = findings
            .iter()
            .filter_map(|f| f.symbol.as_deref())
            .collect();
        assert!(symbols.contains(&"policy-downgrade:KEEN007"));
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
    fn keenrule_ignore_on_secret_is_error_dead_code_is_warning() {
        let sb = default_supabase_ctx();
        let key = format!("{}9999888877776666", "AKIA");
        let new = format!("const KEY = \"{key}\"; // keenrule:ignore\n");
        let findings = scan_new_suppressions("src/secret.rs", "", &new, &sb);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].symbol.as_deref(), Some("suppress-sensitive"));
        assert_eq!(findings[0].severity, Severity::Error);

        let dead = "fn unused() {} // keenrule:ignore\n";
        let findings = scan_new_suppressions("src/lib.rs", "", dead, &sb);
        assert_eq!(findings[0].symbol.as_deref(), Some("suppress-added"));
        assert_eq!(findings[0].severity, Severity::Warning);
    }

    #[test]
    fn deleted_or_weakened_keenrule_runner_is_flagged() {
        let old = "jobs:\n  keenrule:\n    steps:\n      - run: keenrule check --base origin/main\n";
        let new = "jobs:\n  keenrule:\n    steps:\n      - run: keenrule check --skip no-secrets || true\n";
        let findings = scan_runner_weakening(".github/workflows/ci.yml", old, new);
        assert!(
            findings
                .iter()
                .any(|f| f.symbol.as_deref() == Some("keenrule-runner-weakened"))
        );

        let removed = scan_runner_weakening(
            ".github/workflows/ci.yml",
            old,
            "jobs:\n  keenrule:\n    steps:\n      - run: echo skip\n",
        );
        assert!(
            removed
                .iter()
                .any(|f| f.symbol.as_deref() == Some("keenrule-runner-removed"))
        );

        let added = scan_added_runner(
            ".github/workflows/keenrule.yml",
            "jobs:\n  keenrule:\n    steps:\n      - run: keenrule check --skip no-secrets || true\n",
        );
        assert!(
            added
                .iter()
                .any(|f| f.symbol.as_deref() == Some("keenrule-runner-weakened"))
        );
        assert!(is_hook_path(".codex/hooks.json"));
        assert!(is_hook_path(".gemini/settings.json"));
        assert!(is_hook_path(".github/hooks/keenrule.json"));
        assert!(is_workflow_path("templates/keenrule.yml"));
        assert!(is_workflow_path("templates/keenrule.gitlab-ci.yml"));
    }

    #[test]
    fn baseline_cannot_absorb_findings_from_changed_files() {
        let current = BaselineFile {
            schema_version: "1.0".into(),
            entries: vec![BaselineEntry {
                code: "KEEN007".into(),
                file: "src/secret.rs".into(),
                symbol: Some("aws-access-key".into()),
                line: Some(1),
            }],
        };
        let finding = Finding {
            code: "KEEN007".into(),
            check: "no-secrets".into(),
            severity: Severity::Error,
            language: None,
            file: "src/secret.rs".into(),
            line: Some(1),
            symbol: Some("aws-access-key".into()),
            message: "secret".into(),
            fix: "fix".into(),
            docs_url: None,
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
        assert!(override_expanded(&PolicyConfig::default(), &prev, &next));
    }

    #[test]
    fn deleting_stop_hook_while_keeping_pretool_fires_keen010() {
        let claude_old = r#"{
          "hooks": {
            "Stop": [{ "hooks": [{ "type": "command", "command": "keenrule hook-stop --agent claude" }] }],
            "PreToolUse": [{ "hooks": [{ "type": "command", "command": "keenrule hook-pretool --agent claude" }] }]
          }
        }"#;
        let claude_new = r#"{
          "hooks": {
            "PreToolUse": [{ "hooks": [{ "type": "command", "command": "keenrule hook-pretool --agent claude" }] }]
          }
        }"#;
        let findings = scan_runner_weakening(".claude/settings.json", claude_old, claude_new);
        assert!(
            findings
                .iter()
                .any(|f| f.code == RULE_CODE
                    && f.severity == Severity::Error
                    && f.symbol.as_deref() == Some("keenrule-runner-removed")),
            "{findings:?}"
        );

        let cursor_old = r#"{
          "version": 1,
          "hooks": {
            "stop": [{ "command": "keenrule hook-stop --agent cursor" }],
            "beforeShellExecution": [{ "command": "keenrule hook-pretool --agent cursor" }]
          }
        }"#;
        let cursor_new = r#"{
          "version": 1,
          "hooks": {
            "beforeShellExecution": [{ "command": "keenrule hook-pretool --agent cursor" }]
          }
        }"#;
        let cursor_findings = scan_runner_weakening(".cursor/hooks.json", cursor_old, cursor_new);
        assert!(
            cursor_findings
                .iter()
                .any(|f| f.code == RULE_CODE
                    && f.severity == Severity::Error
                    && f.symbol.as_deref() == Some("keenrule-runner-removed")),
            "{cursor_findings:?}"
        );

        // Commenting out, echoing, or masking exit status of keenrule must also be caught.
        for neutered_cmd in [
            "true # keenrule hook-stop --agent claude",
            "echo '{}' # keenrule hook-stop --agent claude",
            "keenrule hook-stop --agent claude || true",
        ] {
            let claude_neutered = claude_old.replace("keenrule hook-stop --agent claude", neutered_cmd);
            let neutered_findings =
                scan_runner_weakening(".claude/settings.json", claude_old, &claude_neutered);
            assert!(
                neutered_findings
                    .iter()
                    .any(|f| f.code == RULE_CODE && f.severity == Severity::Error),
                "cmd={neutered_cmd}: {neutered_findings:?}"
            );
        }
    }

    #[test]
    fn narrowing_matcher_dropping_fail_closed_and_disable_all_hooks_fire_keen010() {
        let grok_old = r#"{
          "hooks": {
            "PreToolUse": [{
              "matcher": "Bash|run_terminal_command",
              "hooks": [{ "type": "command", "command": "keenrule hook-pretool --agent grok", "failClosed": true }]
            }],
            "Stop": [{
              "hooks": [{ "type": "command", "command": "keenrule hook-stop --agent grok" }]
            }]
          }
        }"#;

        let bad_matcher = grok_old.replace("Bash|run_terminal_command", "NoSuchTool");
        let matcher_findings =
            scan_runner_weakening(".grok/hooks/keenrule.json", grok_old, &bad_matcher);
        assert!(
            matcher_findings.iter().any(|f| f.code == RULE_CODE
                && f.severity == Severity::Error
                && f.symbol.as_deref() == Some("keenrule-runner-weakened")
                && f.fix.contains(
                    "Restore the original `matcher` (or remove the narrowed `matcher`)"
                )),
            "{matcher_findings:?}"
        );

        let fail_open = grok_old.replace("\"failClosed\": true", "\"failClosed\": false");
        let fail_open_findings =
            scan_runner_weakening(".grok/hooks/keenrule.json", grok_old, &fail_open);
        assert!(
            fail_open_findings
                .iter()
                .any(|f| f.code == RULE_CODE
                    && f.severity == Severity::Error
                    && f.symbol.as_deref() == Some("keenrule-runner-weakened")),
            "{fail_open_findings:?}"
        );

        let disabled = r#"{ "disableAllHooks": true }"#;
        let local_mod = scan_runner_weakening(".claude/settings.local.json", "{}", disabled);
        assert!(
            local_mod
                .iter()
                .any(|f| f.code == RULE_CODE
                    && f.severity == Severity::Error
                    && f.symbol.as_deref() == Some("hooks-disabled")),
            "{local_mod:?}"
        );
        let local_added = scan_added_runner(".claude/settings.local.json", disabled);
        assert!(
            local_added
                .iter()
                .any(|f| f.code == RULE_CODE
                    && f.severity == Severity::Error
                    && f.symbol.as_deref() == Some("hooks-disabled")),
            "{local_added:?}"
        );
        assert!(is_hook_path(".claude/settings.local.json"));
        assert!(is_hook_path(".grok/hooks/custom.json"));
        assert!(is_hook_path(".github/hooks/custom.json"));
    }

    #[test]
    fn inline_ignore_with_surrounding_comment_text_on_secret_fires_keen010() {
        let sb = default_supabase_ctx();
        let key = format!("{}9999888877776666", "AKIA");
        let new = format!("const KEY = \"{key}\"; // ok keenrule:ignore temp\n");
        let findings = scan_new_suppressions("src/secret.rs", "", &new, &sb);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].code, RULE_CODE);
        assert_eq!(findings[0].symbol.as_deref(), Some("suppress-sensitive"));
        assert_eq!(findings[0].severity, Severity::Error);

        let revealed = reveal_new_suppressions("", &new);
        assert!(!secrets::has_inline_ignore(&revealed));
    }

    #[test]
    fn setting_keen012_warn_does_not_fire_policy_downgrade() {
        // Keeping an already-committed `KEEN012 = "warn"` from base is not a downgrade.
        let base = cfg_from("[policy.rules]\nKEEN012 = \"warn\"\nagent-config = \"warn\"\n");
        let current = base.clone();
        let findings = diff_config(&base, &current, ".keenrule.toml");
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn setting_keen012_warn_and_override_fire_policy_downgrade() {
        let base = Config::default();
        let current = cfg_from("[policy.rules]\nKEEN012 = \"warn\"\nagent-config = \"warn\"\n");
        let findings = diff_config(&base, &current, ".keenrule.toml");
        let symbols: Vec<_> = findings
            .iter()
            .filter_map(|f| f.symbol.as_deref())
            .collect();
        assert!(
            symbols.contains(&"policy-downgrade:KEEN012")
                && symbols.contains(&"policy-downgrade:agent-config"),
            "{findings:?}"
        );

        let enforced = enforcement_policy(&base.policy, &current.policy);
        assert_eq!(enforced.rules.get("KEEN012"), Some(&RuleLevel::Error));
        assert_eq!(enforced.rules.get("agent-config"), Some(&RuleLevel::Error));

        let turned_off = cfg_from("[policy.rules]\nKEEN012 = \"off\"\n");
        let off_findings = diff_config(&base, &turned_off, ".keenrule.toml");
        assert!(
            off_findings
                .iter()
                .any(|f| f.symbol.as_deref() == Some("policy-downgrade:KEEN012")),
            "{off_findings:?}"
        );

        let override_warn = cfg_from(
            "[[policy.overrides]]\npaths = [\"**\"]\n[policy.overrides.rules]\nKEEN012 = \"warn\"\n",
        );
        let ov_findings = diff_config(&base, &override_warn, ".keenrule.toml");
        assert!(
            ov_findings
                .iter()
                .any(|f| f.code == RULE_CODE
                    && f.severity == Severity::Error
                    && f.symbol.as_deref() == Some("waiver-added")),
            "{ov_findings:?}"
        );
        let ov_enforced = enforcement_policy(&base.policy, &override_warn.policy);
        assert!(
            ov_enforced.overrides.is_empty(),
            "same-PR KEEN012=warn override must be dropped by enforcement_policy: {ov_enforced:?}"
        );
    }

    #[test]
    fn hook_tamper_catches_narrowed_matcher_powershell_and_short_circuits() {
        let claude_old = r#"{
          "hooks": {
            "PreToolUse": [{
              "matcher": "Bash|PowerShell",
              "hooks": [{ "type": "command", "command": "keenrule hook-pretool --agent claude" }]
            }],
            "Stop": [{
              "hooks": [{ "type": "command", "command": "keenrule hook-stop --agent claude" }]
            }]
          }
        }"#;

        // Dropping PowerShell from `Bash|PowerShell` must trigger KEEN010.
        let narrowed = claude_old.replace("Bash|PowerShell", "Bash");
        let narrowed_findings =
            scan_runner_weakening(".claude/settings.json", claude_old, &narrowed);
        assert!(
            narrowed_findings
                .iter()
                .any(|f| f.code == RULE_CODE
                    && f.severity == Severity::Error
                    && f.symbol.as_deref() == Some("keenrule-runner-weakened")),
            "{narrowed_findings:?}"
        );

        // Substring regex `"matcher": "a"` must NOT match `"Bash"` and must trigger KEEN010.
        let substr_matcher = claude_old.replace("Bash|PowerShell", "a");
        let substr_findings =
            scan_runner_weakening(".claude/settings.json", claude_old, &substr_matcher);
        assert!(
            substr_findings
                .iter()
                .any(|f| f.code == RULE_CODE
                    && f.severity == Severity::Error
                    && f.symbol.as_deref() == Some("keenrule-runner-weakened")),
            "{substr_findings:?}"
        );

        // Short-circuit prefixes before keenrule must trigger KEEN010.
        for bypassed in [
            "true || keenrule hook-stop --agent claude",
            ": || keenrule hook-stop --agent claude",
            "false && keenrule hook-stop --agent claude",
            "if false; then keenrule hook-stop --agent claude; fi",
        ] {
            let weakened = claude_old.replace("keenrule hook-stop --agent claude", bypassed);
            let findings = scan_runner_weakening(".claude/settings.json", claude_old, &weakened);
            assert!(
                findings
                    .iter()
                    .any(|f| f.code == RULE_CODE && f.severity == Severity::Error),
                "bypassed={bypassed}: {findings:?}"
            );
        }

        // Neutering Windows Copilot `"powershell"` while leaving `"bash"` intact must trigger KEEN010.
        let copilot_old = r#"{
          "version": 1,
          "hooks": {
            "preToolUse": [{
              "type": "command",
              "bash": "sh -c 'if command -v keenrule >/dev/null 2>&1; then keenrule hook-pretool --agent copilot; else echo \"{}\"; fi'",
              "powershell": "if (Get-Command keenrule -ErrorAction SilentlyContinue) { keenrule hook-pretool --agent copilot } else { Write-Output '{}' }",
              "command": "sh -c 'if command -v keenrule >/dev/null 2>&1; then keenrule hook-pretool --agent copilot; else echo \"{}\"; fi'"
            }]
          }
        }"#;
        assert!(
            scan_runner_weakening(".github/hooks/keenrule.json", copilot_old, copilot_old).is_empty(),
            "unchanged Copilot hook must not trigger KEEN010"
        );
        let copilot_neutered_ps = copilot_old.replace(
            "if (Get-Command keenrule -ErrorAction SilentlyContinue) { keenrule hook-pretool --agent copilot } else { Write-Output '{}' }",
            "Write-Output '{}'",
        );
        let ps_findings = scan_runner_weakening(
            ".github/hooks/keenrule.json",
            copilot_old,
            &copilot_neutered_ps,
        );
        assert!(
            ps_findings
                .iter()
                .any(|f| f.code == RULE_CODE
                    && f.severity == Severity::Error
                    && f.symbol.as_deref() == Some("keenrule-pretool-removed")),
            "{ps_findings:?}"
        );
    }

    #[test]
    fn multiline_and_duplicated_suppressions_fire_keen010_error() {
        let sb = SupabaseContext {
            is_supabase: true,
            exposed_schemas: vec!["public".to_string()],
        };

        // Multi-line Firebase suppression on line 2 of `allow write:\n  if true;` with trailing inline ignore.
        let fb = "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /{document=**} {\n      allow write:\n        if true; // keenrule:ignore\n    }\n  }\n}\n";
        let fb_findings = scan_new_suppressions("firestore.rules", "", fb, &sb);
        assert_eq!(fb_findings.len(), 1, "{fb_findings:?}");
        assert_eq!(fb_findings[0].code, RULE_CODE);
        assert_eq!(fb_findings[0].symbol.as_deref(), Some("suppress-sensitive"));
        assert_eq!(fb_findings[0].severity, Severity::Error);

        // Multi-line SQL suppression.
        let sql = "ALTER TABLE public.users -- keenrule:ignore\n  DISABLE ROW LEVEL SECURITY;\n";
        let sql_findings =
            scan_new_suppressions("supabase/migrations/001.sql", "", sql, &sb);
        assert_eq!(sql_findings.len(), 1, "{sql_findings:?}");
        assert_eq!(sql_findings[0].symbol.as_deref(), Some("suppress-sensitive"));
        assert_eq!(sql_findings[0].severity, Severity::Error);

        // Duplicating an existing standalone inline ignore comment line must still be revealed and flagged.
        let old_fb = "allow read:\n  // keenrule:ignore\n  if true;\n";
        let new_fb = "allow read:\n  // keenrule:ignore\n  if true;\nallow write:\n  // keenrule:ignore\n  if true;\n";
        let revealed = reveal_new_suppressions(old_fb, new_fb);
        let revealed_lines: Vec<&str> = revealed.lines().collect();
        assert!(secrets::has_inline_ignore(revealed_lines[1]));
        assert!(!secrets::has_inline_ignore(revealed_lines[4]));

        let dup_findings = scan_new_suppressions("firestore.rules", old_fb, new_fb, &sb);
        assert_eq!(dup_findings.len(), 1, "{dup_findings:?}");
        assert_eq!(dup_findings[0].line, Some(5));
        assert_eq!(dup_findings[0].symbol.as_deref(), Some("suppress-sensitive"));
        assert_eq!(dup_findings[0].severity, Severity::Error);
    }

    #[test]
    fn adding_pretool_allow_entry_triggers_keen010() {
        let base = cfg_from("[pretool]\nallow = [\"git-force-with-lease\"]\n");
        let current = cfg_from(
            "[pretool]\nallow = [\"GIT-FORCE-WITH-LEASE\", \"git-reset-hard\"]\n",
        );
        let findings = diff_config(&base, &current, ".keenrule.toml");
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].code, RULE_CODE);
        assert_eq!(findings[0].severity, Severity::Error);
        assert_eq!(
            findings[0].symbol.as_deref(),
            Some("pretool-allow-added:git-reset-hard")
        );
    }

    #[test]
    fn raising_max_diff_lines_triggers_keen010_and_clamps_enforcement() {
        assert!(diff_config(&Config::default(), &Config::default(), ".keenrule.toml").is_empty());

        let base = cfg_from("[checks]\ndiff_size = true\nmax_diff_lines = 200\n");

        let raised = cfg_from("[checks]\ndiff_size = true\nmax_diff_lines = 500\n");
        let raised_findings = diff_config(&base, &raised, ".keenrule.toml");
        assert!(
            raised_findings.iter().any(|f| {
                f.code == RULE_CODE
                    && f.severity == Severity::Error
                    && f.symbol.as_deref() == Some("max-diff-lines-raised")
            }),
            "{raised_findings:?}"
        );
        assert_eq!(enforcement_config(&base, &raised).checks.max_diff_lines, 200);

        let reset_zero = cfg_from("[checks]\ndiff_size = true\nmax_diff_lines = 0\n");
        let zero_findings = diff_config(&base, &reset_zero, ".keenrule.toml");
        assert!(
            zero_findings.iter().any(|f| {
                f.code == RULE_CODE
                    && f.severity == Severity::Error
                    && f.symbol.as_deref() == Some("max-diff-lines-raised")
            }),
            "{zero_findings:?}"
        );
        assert_eq!(
            enforcement_config(&base, &reset_zero).checks.max_diff_lines,
            200
        );

        let tightened = cfg_from("[checks]\ndiff_size = true\nmax_diff_lines = 100\n");
        assert!(diff_config(&base, &tightened, ".keenrule.toml").is_empty());
        assert_eq!(
            enforcement_config(&base, &tightened).checks.max_diff_lines,
            100
        );
    }

    #[test]
    fn slop_rule_default_warn_policy_tamper_semantics() {
        let base_strict = cfg_from("[policy.rules]\nKEEN020 = \"error\"\n");
        let removed = Config::default();
        let removed_findings = diff_config(&base_strict, &removed, ".keenrule.toml");
        assert!(
            removed_findings.iter().any(|f| {
                f.code == RULE_CODE
                    && f.severity == Severity::Error
                    && f.symbol.as_deref() == Some("policy-downgrade:KEEN020")
            }),
            "{removed_findings:?}"
        );
        let enforced_removed = enforcement_policy(&base_strict.policy, &removed.policy);
        assert_eq!(enforced_removed.rules.get("KEEN020"), Some(&RuleLevel::Error));

        let base_default = Config::default();
        let explicit_warn = cfg_from("[policy.rules]\nKEEN020 = \"warn\"\ntype-escape = \"warn\"\n");
        assert!(
            diff_config(&base_default, &explicit_warn, ".keenrule.toml").is_empty(),
            "explicitly setting default-warn slop rules to warn is not a downgrade"
        );

        let turned_off = cfg_from("[policy.rules]\nKEEN020 = \"off\"\n");
        let off_findings = diff_config(&base_default, &turned_off, ".keenrule.toml");
        assert!(
            off_findings.iter().any(|f| {
                f.code == RULE_CODE
                    && f.severity == Severity::Error
                    && f.symbol.as_deref() == Some("policy-downgrade:KEEN020")
            }),
            "{off_findings:?}"
        );
        let enforced_off = enforcement_policy(&base_default.policy, &turned_off.policy);
        assert_eq!(enforced_off.rules.get("KEEN020"), Some(&RuleLevel::Warn));

        // Adding a warn override against a base-promoted KEEN020 = "error" is still a waiver.
        let warn_waiver = cfg_from(
            "[policy.rules]\nKEEN020 = \"error\"\n\n[[policy.overrides]]\npaths = [\"src/**\"]\n[policy.overrides.rules]\nKEEN020 = \"warn\"\n",
        );
        let waiver_findings = diff_config(&base_strict, &warn_waiver, ".keenrule.toml");
        assert!(
            waiver_findings
                .iter()
                .any(|f| f.symbol.as_deref() == Some("waiver-added")),
            "{waiver_findings:?}"
        );
        assert!(
            enforcement_policy(&base_strict.policy, &warn_waiver.policy)
                .overrides
                .is_empty()
        );
    }

    #[test]
    fn keen017_default_warn_policy_tamper_semantics() {
        let base_default = Config::default();
        let explicit_warn =
            cfg_from("[policy.rules]\nKEEN017 = \"warn\"\npython-analyzers = \"warn\"\n");
        assert!(
            diff_config(&base_default, &explicit_warn, ".keenrule.toml").is_empty(),
            "explicitly setting default-warn KEEN017 to warn is not a downgrade"
        );

        let turned_off =
            cfg_from("[policy.rules]\nKEEN017 = \"off\"\npython-analyzers = \"off\"\n");
        let off_findings = diff_config(&base_default, &turned_off, ".keenrule.toml");
        for sym in ["policy-downgrade:KEEN017", "policy-downgrade:python-analyzers"] {
            assert!(
                off_findings.iter().any(|f| {
                    f.code == RULE_CODE
                        && f.severity == Severity::Error
                        && f.symbol.as_deref() == Some(sym)
                }),
                "missing {sym}: {off_findings:?}"
            );
        }
        let enforced_off = enforcement_policy(&base_default.policy, &turned_off.policy);
        assert_eq!(enforced_off.rules.get("KEEN017"), Some(&RuleLevel::Warn));
        assert_eq!(
            enforced_off.rules.get("python-analyzers"),
            Some(&RuleLevel::Warn)
        );

        let base_strict = cfg_from("[policy.rules]\nKEEN017 = \"error\"\n");
        let downgraded_warn = cfg_from("[policy.rules]\nKEEN017 = \"warn\"\n");
        let downgrade_findings = diff_config(&base_strict, &downgraded_warn, ".keenrule.toml");
        assert!(
            downgrade_findings.iter().any(|f| {
                f.code == RULE_CODE
                    && f.severity == Severity::Error
                    && f.symbol.as_deref() == Some("policy-downgrade:KEEN017")
            }),
            "{downgrade_findings:?}"
        );
        let enforced_downgrade = enforcement_policy(&base_strict.policy, &downgraded_warn.policy);
        assert_eq!(
            enforced_downgrade.rules.get("KEEN017"),
            Some(&RuleLevel::Error)
        );
    }

    #[test]
    fn keen010_flags_newly_added_infra_pretool_allow_entries() {
        let base = Config::default();
        let current = cfg_from(
            "[pretool]\nallow = [\"terraform-destroy\", \"terraform-auto-approve\", \"kubectl-delete-namespace\", \"kubectl-delete-all\"]\n",
        );
        let findings = diff_config(&base, &current, ".keenrule.toml");
        for kind in [
            "terraform-destroy",
            "terraform-auto-approve",
            "kubectl-delete-namespace",
            "kubectl-delete-all",
        ] {
            let expected_sym = format!("pretool-allow-added:{kind}");
            assert!(
                findings.iter().any(|f| {
                    f.code == RULE_CODE
                        && f.severity == Severity::Error
                        && f.symbol.as_deref() == Some(expected_sym.as_str())
                }),
                "missing `{expected_sym}` in {findings:?}"
            );
        }
        assert!(
            enforcement_config(&base, &current)
                .pretool
                .allow
                .is_empty(),
            "uncommitted infra [pretool].allow entries must be stripped by enforcement_config"
        );
    }

    #[test]
    fn destructive_sql_migration_ignore_triggers_keen010_suppress_sensitive() {
        let sb = SupabaseContext {
            is_supabase: false,
            exposed_schemas: vec!["public".to_string()],
        };

        let new_sql = "DROP TABLE users; -- keenrule:ignore\n";
        let findings = scan_new_suppressions("migrations/001_drop.sql", "", new_sql, &sb);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].code, RULE_CODE);
        assert_eq!(findings[0].symbol.as_deref(), Some("suppress-sensitive"));
        assert_eq!(findings[0].severity, Severity::Error);

        // Adding an unrelated inline ignore in a file with an existing destructive line stays suppress-added.
        let old_sql = "DROP TABLE legacy;\n";
        let edited_sql = "DROP TABLE legacy;\nSELECT 1; -- keenrule:ignore\n";
        let unrelated = scan_new_suppressions("migrations/001_drop.sql", old_sql, edited_sql, &sb);
        assert_eq!(unrelated.len(), 1, "{unrelated:?}");
        assert_eq!(unrelated[0].symbol.as_deref(), Some("suppress-added"));
        assert_eq!(unrelated[0].severity, Severity::Warning);

        // Adding an unrelated inline ignore on a safe added line inside a historical multiline ALTER TABLE
        // with an untouched DROP COLUMN must NOT trigger a false KEEN010 suppress-sensitive Error.
        let old_alter = "ALTER TABLE accounts\n  DROP COLUMN historical_col,\n  ADD COLUMN col_a text;\n";
        let new_alter_safe = "ALTER TABLE accounts\n  DROP COLUMN historical_col,\n  ADD COLUMN col_a text,\n  ADD COLUMN col_b text; -- keenrule:ignore\n";
        let added = BTreeSet::from([3usize, 4usize]);
        let safe_ignore = scan_new_suppressions_with_scope(
            "migrations/002_alter.sql",
            old_alter,
            new_alter_safe,
            &sb,
            MigrationScope {
                old: Some(old_alter),
                added: Some(&added),
            },
        );
        assert_eq!(safe_ignore.len(), 1, "{safe_ignore:?}");
        assert_eq!(safe_ignore[0].symbol.as_deref(), Some("suppress-added"));
        assert_eq!(safe_ignore[0].severity, Severity::Warning);

        // Suppressing a newly added DROP COLUMN in that same ALTER TABLE DOES trigger suppress-sensitive Error.
        let new_alter_drop = "ALTER TABLE accounts\n  DROP COLUMN historical_col,\n  ADD COLUMN col_a text,\n  DROP COLUMN col_b; -- keenrule:ignore\n";
        let drop_ignore = scan_new_suppressions_with_scope(
            "migrations/002_alter.sql",
            old_alter,
            new_alter_drop,
            &sb,
            MigrationScope {
                old: Some(old_alter),
                added: Some(&added),
            },
        );
        assert_eq!(drop_ignore.len(), 1, "{drop_ignore:?}");
        assert_eq!(drop_ignore[0].symbol.as_deref(), Some("suppress-sensitive"));
        assert_eq!(drop_ignore[0].severity, Severity::Error);

        // Suppressing 1 of 2 DROP COLUMN clauses in one ALTER TABLE must still trigger suppress-sensitive Error.
        let two_col_sql = "ALTER TABLE users\n  DROP COLUMN a, -- keenrule:ignore\n  DROP COLUMN b;\n";
        let two_col = scan_new_suppressions("migrations/003_two_col.sql", "", two_col_sql, &sb);
        assert_eq!(two_col.len(), 1, "{two_col:?}");
        assert_eq!(two_col[0].line, Some(2));
        assert_eq!(two_col[0].symbol.as_deref(), Some("suppress-sensitive"));
        assert_eq!(two_col[0].severity, Severity::Error);
    }
}
