use crate::report::{CheckReport, Finding, Severity};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const BASELINE_SCHEMA_VERSION: &str = "1.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleLevel {
    Off,
    Warn,
    Error,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    pub rules: BTreeMap<String, RuleLevel>,
    pub overrides: Vec<PolicyOverride>,
    pub baseline_file: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyOverride {
    pub paths: Vec<String>,
    pub rules: BTreeMap<String, RuleLevel>,
    pub owner: Option<String>,
    pub reason: Option<String>,
    pub expires: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineFile {
    pub schema_version: String,
    pub entries: Vec<BaselineEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub code: String,
    pub file: String,
    pub symbol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
}

impl BaselineEntry {
    pub fn from_finding(f: &Finding) -> Self {
        Self {
            code: f.code.clone(),
            file: f.file.clone(),
            symbol: f.symbol.clone(),
            // Bind secret, CI/container, tamper, exposure, agent-config, and AI-slop findings per
            // line so adding a second issue in the same file is never masked; keep KEEN001–KEEN006
            // and KEEN013 (`typosquat:<name>` is already unique per package) resilient to line shifts.
            line: if matches!(
                f.code.as_str(),
                "KEEN007"
                    | "KEEN008"
                    | "KEEN010"
                    | "KEEN011"
                    | "KEEN012"
                    | "KEEN020"
                    | "KEEN021"
                    | "KEEN022"
                    | "KEEN024"
                    | "KEEN025"
            ) {
                f.line
            } else {
                None
            },
        }
    }
}

#[derive(Debug, Clone)]
pub struct PolicyOutcome {
    pub report: CheckReport,
    pub suppressed_by_baseline: usize,
    pub fixed_since_baseline: usize,
    pub expired_waivers: usize,
}

/// Write sorted, deduplicated baseline entries extracted from `report.findings`.
pub fn save_baseline(path: &Path, report: &CheckReport) -> Result<usize, String> {
    let unique: BTreeSet<BaselineEntry> = report
        .findings
        .iter()
        .map(BaselineEntry::from_finding)
        .collect();
    let count = unique.len();

    let baseline = BaselineFile {
        schema_version: BASELINE_SCHEMA_VERSION.to_string(),
        entries: unique.into_iter().collect(),
    };

    let mut json = serde_json::to_string_pretty(&baseline)
        .map_err(|e| format!("failed to serialize baseline: {e}"))?;
    json.push('\n');

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
    }

    fs::write(path, json)
        .map_err(|e| format!("failed to write baseline {}: {e}", path.display()))?;

    Ok(count)
}

/// Load a baseline file from `path`, returning `Ok(None)` if it does not exist.
pub fn load_baseline(path: &Path) -> Result<Option<BaselineFile>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read baseline {}: {e}", path.display()))?;
    let baseline: BaselineFile = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid baseline JSON in {}: {e}", path.display()))?;
    Ok(Some(baseline))
}

/// Rules whose unconfigured default policy level is `warn` (accepted by rule code or check name).
/// Shared with `tamper::default_rule_level` so policy evaluation and KEEN010 tamper checks stay aligned.
pub(crate) fn is_default_warn_rule(key: &str) -> bool {
    matches!(
        key.trim().to_ascii_lowercase().replace('_', "-").as_str(),
        "keen017"
            | "keen020"
            | "keen021"
            | "keen022"
            | "keen023"
            | "keen024"
            | "keen025"
            | "python-analyzers"
            | "type-escape"
            | "swallowed-errors"
            | "over-mocking"
            | "diff-size"
            | "strictness-weakening"
            | "unvalidated-parse"
    )
}

/// Apply policy rules, path overrides (with waiver expiry enforcement), and baseline ratcheting.
pub fn apply_policy(
    mut report: CheckReport,
    policy: &PolicyConfig,
    baseline: Option<&BaselineFile>,
    today_ymd: &str,
) -> PolicyOutcome {
    let baseline_set: HashSet<&BaselineEntry> = baseline
        .map(|b| b.entries.iter().collect())
        .unwrap_or_default();
    let mut seen_in_current: HashSet<BaselineEntry> = HashSet::new();

    let mut suppressed_by_baseline = 0usize;
    let mut expired_waivers = 0usize;
    let mut kept = Vec::with_capacity(report.findings.len());

    for mut finding in report.findings {
        let entry = if baseline.is_some() {
            let e = BaselineEntry::from_finding(&finding);
            seen_in_current.insert(e.clone());
            Some(e)
        } else {
            None
        };

        // Unconfigured KEEN008 and KEEN011–KEEN013 (mixed error/warn) and unconditionally
        // default-warn rules (KEEN017, KEEN020–KEEN025) keep native warning severity.
        // Other checks default to error.
        let mut level = lookup_rule(&policy.rules, &finding).unwrap_or_else(|| {
            if (matches!(
                finding.code.as_str(),
                "KEEN008" | "KEEN011" | "KEEN012" | "KEEN013"
            ) || is_default_warn_rule(&finding.code))
                && finding.severity == Severity::Warning
            {
                RuleLevel::Warn
            } else {
                RuleLevel::Error
            }
        });

        for ov in &policy.overrides {
            if !ov
                .paths
                .iter()
                .any(|pat| path_matches_glob(pat, &finding.file))
            {
                continue;
            }
            let Some(override_level) = lookup_rule(&ov.rules, &finding) else {
                continue;
            };

            if let Some(expires) = ov
                .expires
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && (!is_valid_ymd(expires) || today_ymd > expires)
            {
                if is_downgrade(level, override_level) {
                    expired_waivers += 1;
                    append_expired_note(
                        &mut finding.message,
                        expires,
                        ov.owner.as_deref(),
                        ov.reason.as_deref(),
                    );
                }
                continue;
            }

            level = override_level;
        }

        match level {
            // KEEN010 is governed by the base-revision level applied after policy.
            RuleLevel::Off if finding.code != "KEEN010" => continue,
            RuleLevel::Off => {}
            RuleLevel::Warn => finding.severity = Severity::Warning,
            RuleLevel::Error if finding.code != "KEEN010" => finding.severity = Severity::Error,
            RuleLevel::Error => {}
        }

        if finding.code != "KEEN010"
            && let Some(ref e) = entry
            && baseline_set.contains(e)
        {
            suppressed_by_baseline += 1;
            continue;
        }

        kept.push(finding);
    }

    // Only report baselined items as fixed on full-repo scans; diff scans omit unchanged files.
    let fixed_since_baseline = if report.base_ref.is_none() {
        baseline_set
            .iter()
            .filter(|e| !seen_in_current.contains(*e))
            .count()
    } else {
        0
    };

    report.findings = kept;
    let report = report.finalize();

    PolicyOutcome {
        report,
        suppressed_by_baseline,
        fixed_since_baseline,
        expired_waivers,
    }
}

/// Compute the current UTC date formatted as `YYYY-MM-DD`.
pub fn current_date_ymd() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    days_to_ymd((secs / 86_400) as i64)
}

fn is_valid_ymd(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    if !b[0..4].iter().all(u8::is_ascii_digit)
        || !b[5..7].iter().all(u8::is_ascii_digit)
        || !b[8..10].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let Ok(month) = s[5..7].parse::<u32>() else {
        return false;
    };
    let Ok(day) = s[8..10].parse::<u32>() else {
        return false;
    };
    (1..=12).contains(&month) && (1..=31).contains(&day)
}

/// Match a normalized file path against a glob pattern supporting `*`, `**`, `?`, and directory prefixes.
pub fn path_matches_glob(pattern: &str, path: &str) -> bool {
    let pat_owned = normalize_path(pattern);
    let path_owned = normalize_path(path);
    let pat = pat_owned.as_str();
    let path = path_owned.as_str();

    if pat.is_empty() {
        return false;
    }

    if let Some(dir_prefix) = pat.strip_suffix('/') {
        let dir_prefix = dir_prefix.trim_end_matches('/');
        if dir_prefix.is_empty() {
            return false;
        }
        if !has_glob_meta(dir_prefix) {
            return path == dir_prefix || path.starts_with(&format!("{dir_prefix}/"));
        }
        let expanded = format!("{dir_prefix}/**");
        return match_segments(&expanded, path);
    }

    if !has_glob_meta(pat) {
        return path == pat || path.starts_with(&format!("{pat}/"));
    }

    match_segments(pat, path)
}

fn lookup_rule(rules: &BTreeMap<String, RuleLevel>, finding: &Finding) -> Option<RuleLevel> {
    rules
        .get(&finding.code)
        .or_else(|| rules.get(&finding.check))
        .copied()
}

fn is_downgrade(current: RuleLevel, target: RuleLevel) -> bool {
    rule_rank(target) < rule_rank(current)
}

fn rule_rank(level: RuleLevel) -> u8 {
    match level {
        RuleLevel::Off => 0,
        RuleLevel::Warn => 1,
        RuleLevel::Error => 2,
    }
}

fn append_expired_note(
    message: &mut String,
    expires: &str,
    owner: Option<&str>,
    reason: Option<&str>,
) {
    let mut extra = Vec::new();
    if let Some(o) = owner.map(str::trim).filter(|s| !s.is_empty()) {
        extra.push(format!("owner: {o}"));
    }
    if let Some(r) = reason.map(str::trim).filter(|s| !s.is_empty()) {
        extra.push(format!("reason: {r}"));
    }
    let note = if extra.is_empty() {
        format!("Waiver expired on {expires}")
    } else {
        format!("Waiver expired on {expires} ({})", extra.join(", "))
    };
    if message.contains(&note) {
        return;
    }
    if !message.is_empty() && !message.ends_with(' ') {
        message.push_str(" — ");
    }
    message.push_str(&note);
}

fn normalize_path(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let mut s = replaced.as_str();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s.to_string()
}

fn has_glob_meta(s: &str) -> bool {
    s.contains('*') || s.contains('?')
}

fn match_segments(pattern: &str, path: &str) -> bool {
    let pat_segs: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    let path_segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();

    let p_len = pat_segs.len();
    let s_len = path_segs.len();
    let mut dp = vec![vec![false; s_len + 1]; p_len + 1];
    dp[p_len][s_len] = true;

    for pi in (0..p_len).rev() {
        if pat_segs[pi] == "**" {
            dp[pi][s_len] = dp[pi + 1][s_len];
            for si in (0..s_len).rev() {
                dp[pi][si] = dp[pi + 1][si] || dp[pi][si + 1];
            }
        } else {
            for si in 0..s_len {
                if segment_matches(pat_segs[pi], path_segs[si]) {
                    dp[pi][si] = dp[pi + 1][si + 1];
                }
            }
        }
    }

    dp[0][0]
}

fn segment_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }

    pi == p.len()
}

fn days_to_ymd(days_since_epoch: i64) -> String {
    // Howard Hinnant's civil-from-days algorithm (UTC, proleptic Gregorian calendar).
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::ReportSummary;
    use std::path::PathBuf;

    fn sample_finding(code: &str, check: &str, file: &str, symbol: Option<&str>) -> Finding {
        Finding {
            code: code.to_string(),
            check: check.to_string(),
            severity: Severity::Error,
            language: Some("rust".to_string()),
            file: file.to_string(),
            line: Some(10),
            symbol: symbol.map(str::to_string),
            message: format!("{check} failed in {file}"),
            fix: "Fix it".to_string(),
            docs_url: None,
        }
    }

    fn sample_report(findings: Vec<Finding>) -> CheckReport {
        CheckReport {
            schema_version: "1.0".to_string(),
            tool: "keenrule".to_string(),
            repo_name: "demo".to_string(),
            base_ref: Some("HEAD".to_string()),
            passed: true,
            elapsed_ms: 12,
            files_scanned: 5,
            bytes_scanned: 0,
            tokens_saved_estimate: 0,
            languages_detected: vec!["rust".to_string()],
            checks_run: vec!["require-tests".to_string(), "dead-code".to_string()],
            summary: ReportSummary::default(),
            findings,
        }
        .finalize()
    }

    fn temp_baseline_path(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "keenrule-policy-test-{}-{}-{}.json",
            name,
            std::process::id(),
            nanos
        ))
    }

    #[test]
    fn glob_matching_supports_stars_double_stars_and_dir_prefixes() {
        assert!(path_matches_glob("legacy/**", "legacy/old.rs"));
        assert!(path_matches_glob("legacy/**", "legacy/deep/nested/file.rs"));
        assert!(!path_matches_glob("legacy/**", "legacy_v2/old.rs"));

        assert!(path_matches_glob("src/*.rs", "src/main.rs"));
        assert!(!path_matches_glob("src/*.rs", "src/sub/main.rs"));

        assert!(path_matches_glob("**/*.test.ts", "app.test.ts"));
        assert!(path_matches_glob("**/*.test.ts", "web/src/app.test.ts"));
        assert!(!path_matches_glob("**/bar.rs", "foobar.rs"));

        assert!(path_matches_glob("legacy/", "legacy/mod.rs"));
        assert!(path_matches_glob("legacy", "legacy/sub/mod.rs"));
        assert!(!path_matches_glob("legacy", "legacy2/mod.rs"));

        assert!(path_matches_glob("src/main.rs", "./src/main.rs"));
        assert!(path_matches_glob("legacy/**", r"legacy\win\file.rs"));
    }

    #[test]
    fn rule_levels_and_path_overrides_apply_off_warn_error() {
        let report = sample_report(vec![
            sample_finding("KEEN001", "require-tests", "src/core.rs", None),
            sample_finding("KEEN006", "dead-code", "legacy/old.rs", Some("unused_fn")),
            sample_finding("KEEN004", "require-assertions", "legacy/old_test.rs", Some("t1")),
            sample_finding("KEEN006", "dead-code", "src/live.rs", Some("dead_live")),
        ]);

        let policy = PolicyConfig {
            rules: BTreeMap::from([
                ("dead-code".to_string(), RuleLevel::Warn),
                ("KEEN004".to_string(), RuleLevel::Error),
            ]),
            overrides: vec![
                PolicyOverride {
                    paths: vec!["legacy/**".to_string()],
                    rules: BTreeMap::from([
                        ("dead-code".to_string(), RuleLevel::Off),
                        ("require-assertions".to_string(), RuleLevel::Warn),
                    ]),
                    owner: Some("@platform".to_string()),
                    reason: Some("Migrating legacy module".to_string()),
                    expires: Some("2026-12-31".to_string()),
                },
                PolicyOverride {
                    paths: vec!["src/live.rs".to_string()],
                    rules: BTreeMap::from([("KEEN006".to_string(), RuleLevel::Error)]),
                    ..Default::default()
                },
            ],
            baseline_file: None,
        };

        let outcome = apply_policy(report, &policy, None, "2026-06-01");
        assert_eq!(outcome.expired_waivers, 0);
        assert_eq!(outcome.suppressed_by_baseline, 0);
        // legacy/old.rs dead-code was dropped by Off
        assert_eq!(outcome.report.findings.len(), 3);
        assert_eq!(outcome.report.summary.errors, 2); // src/core.rs + src/live.rs escalated to Error
        assert_eq!(outcome.report.summary.warnings, 1); // legacy/old_test.rs downgraded to Warn
        assert!(!outcome.report.passed);

        let by_file: BTreeMap<&str, Severity> = outcome
            .report
            .findings
            .iter()
            .map(|f| (f.file.as_str(), f.severity))
            .collect();
        assert_eq!(by_file.get("src/core.rs"), Some(&Severity::Error));
        assert_eq!(by_file.get("src/live.rs"), Some(&Severity::Error));
        assert_eq!(by_file.get("legacy/old_test.rs"), Some(&Severity::Warning));
        assert!(!by_file.contains_key("legacy/old.rs"));
    }

    #[test]
    fn expired_waivers_revert_to_error_and_annotate_message() {
        let report = sample_report(vec![
            sample_finding("KEEN006", "dead-code", "legacy/old.rs", Some("stale_fn")),
            sample_finding("KEEN001", "require-tests", "legacy/api.rs", None),
        ]);

        let policy = PolicyConfig {
            overrides: vec![PolicyOverride {
                paths: vec!["legacy/**".to_string()],
                rules: BTreeMap::from([
                    ("dead-code".to_string(), RuleLevel::Off),
                    ("require-tests".to_string(), RuleLevel::Warn),
                ]),
                owner: Some("@team".to_string()),
                reason: Some("Temporary waiver".to_string()),
                expires: Some("2026-05-01".to_string()),
            }],
            ..Default::default()
        };

        // On expiry date itself, waiver is still active.
        let active = apply_policy(report.clone(), &policy, None, "2026-05-01");
        assert_eq!(active.expired_waivers, 0);
        assert_eq!(active.report.findings.len(), 1);
        assert_eq!(active.report.findings[0].severity, Severity::Warning);
        assert!(active.report.passed);

        // One day past expiry, waivers are ignored and findings flip back to Error.
        let expired = apply_policy(report, &policy, None, "2026-05-02");
        assert_eq!(expired.expired_waivers, 2);
        assert_eq!(expired.report.findings.len(), 2);
        assert_eq!(expired.report.summary.errors, 2);
        assert_eq!(expired.report.summary.warnings, 0);
        assert!(!expired.report.passed);
        for f in &expired.report.findings {
            assert_eq!(f.severity, Severity::Error);
            assert!(
                f.message.contains("Waiver expired on 2026-05-01"),
                "unexpected message: {}",
                f.message
            );
        }
    }

    #[test]
    fn malformed_expiry_dates_are_treated_as_expired() {
        for bad_expires in ["never", "2026-5-1", "2026/05/01"] {
            let report = sample_report(vec![sample_finding(
                "KEEN006",
                "dead-code",
                "legacy/old.rs",
                Some("stale_fn"),
            )]);
            let policy = PolicyConfig {
                overrides: vec![PolicyOverride {
                    paths: vec!["legacy/**".to_string()],
                    rules: BTreeMap::from([("dead-code".to_string(), RuleLevel::Off)]),
                    expires: Some(bad_expires.to_string()),
                    ..Default::default()
                }],
                ..Default::default()
            };

            let outcome = apply_policy(report, &policy, None, "2026-01-01");
            assert_eq!(outcome.expired_waivers, 1, "expires={bad_expires}");
            assert_eq!(outcome.report.findings.len(), 1, "expires={bad_expires}");
            assert_eq!(outcome.report.findings[0].severity, Severity::Error);
            assert!(!outcome.report.passed);
            assert!(
                outcome.report.findings[0]
                    .message
                    .contains(&format!("Waiver expired on {bad_expires}")),
                "unexpected message for {bad_expires}: {}",
                outcome.report.findings[0].message
            );
        }
    }

    #[test]
    fn baseline_save_load_and_ratchet_suppression() {
        let path = temp_baseline_path("ratchet");
        assert!(load_baseline(&path).unwrap().is_none());

        // Save baseline with a duplicate finding to verify sorting + deduplication.
        let initial = sample_report(vec![
            sample_finding("KEEN006", "dead-code", "src/b.rs", Some("old_b")),
            sample_finding("KEEN006", "dead-code", "src/a.rs", Some("old_a")),
            sample_finding("KEEN006", "dead-code", "src/a.rs", Some("old_a")),
        ]);
        let saved_count = save_baseline(&path, &initial).unwrap();
        assert_eq!(saved_count, 2);

        let loaded = load_baseline(&path).unwrap().expect("baseline should load");
        assert_eq!(loaded.schema_version, BASELINE_SCHEMA_VERSION);
        assert_eq!(loaded.entries.len(), 2);
        assert_eq!(loaded.entries[0].file, "src/a.rs");
        assert_eq!(loaded.entries[1].file, "src/b.rs");

        // Full-repo scan (base_ref: None): src/a.rs was fixed, src/b.rs still exists, src/c.rs is new.
        let mut next = sample_report(vec![
            sample_finding("KEEN006", "dead-code", "src/b.rs", Some("old_b")),
            sample_finding("KEEN006", "dead-code", "src/c.rs", Some("new_c")),
        ]);
        next.base_ref = None;
        let outcome = apply_policy(next, &PolicyConfig::default(), Some(&loaded), "2026-06-01");
        assert_eq!(outcome.suppressed_by_baseline, 1);
        assert_eq!(outcome.fixed_since_baseline, 1);
        assert_eq!(outcome.report.findings.len(), 1);
        assert_eq!(outcome.report.findings[0].file, "src/c.rs");
        assert_eq!(outcome.report.summary.errors, 1);
        assert!(!outcome.report.passed);

        // Diff-scoped scan (base_ref: Some): absent baselined entries are not reported as fixed.
        let diff_only = sample_report(vec![sample_finding(
            "KEEN006",
            "dead-code",
            "src/b.rs",
            Some("old_b"),
        )]);
        let diff_outcome = apply_policy(
            diff_only,
            &PolicyConfig::default(),
            Some(&loaded),
            "2026-06-01",
        );
        assert_eq!(diff_outcome.suppressed_by_baseline, 1);
        assert_eq!(diff_outcome.fixed_since_baseline, 0);
        assert!(diff_outcome.report.findings.is_empty());
        assert!(diff_outcome.report.passed);

        // If only baselined findings remain on a full scan, report passes after finalize().
        let mut only_legacy = sample_report(vec![sample_finding(
            "KEEN006",
            "dead-code",
            "src/b.rs",
            Some("old_b"),
        )]);
        only_legacy.base_ref = None;
        let clean = apply_policy(
            only_legacy,
            &PolicyConfig::default(),
            Some(&loaded),
            "2026-06-01",
        );
        assert_eq!(clean.suppressed_by_baseline, 1);
        assert_eq!(clean.fixed_since_baseline, 1);
        assert!(clean.report.findings.is_empty());
        assert_eq!(clean.report.summary.errors, 0);
        assert!(clean.report.passed);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn baseline_keys_keen007_and_keen008_by_line() {
        let path = temp_baseline_path("line-scoped");
        let mut secret_line_5 = sample_finding("KEEN007", "no-secrets", "config.ts", Some("api-key"));
        secret_line_5.line = Some(5);
        let mut ci_line_8 = sample_finding("KEEN008", "ci-supply-chain", "k8s/app.yaml", Some("privileged"));
        ci_line_8.line = Some(8);
        let dead_code = sample_finding("KEEN006", "dead-code", "src/old.rs", Some("unused"));

        let initial = sample_report(vec![secret_line_5.clone(), ci_line_8.clone(), dead_code.clone()]);
        assert_eq!(save_baseline(&path, &initial).unwrap(), 3);

        let raw_json = fs::read_to_string(&path).unwrap();
        assert!(raw_json.contains("\"line\": 5"), "missing KEEN007 line: {raw_json}");
        assert!(raw_json.contains("\"line\": 8"), "missing KEEN008 line: {raw_json}");
        assert_eq!(raw_json.matches("\"line\"").count(), 2, "KEEN006 should omit line: {raw_json}");

        let loaded = load_baseline(&path).unwrap().expect("baseline should load");

        let mut secret_line_12 = secret_line_5.clone();
        secret_line_12.line = Some(12);
        let mut ci_line_20 = ci_line_8.clone();
        ci_line_20.line = Some(20);
        let mut dead_code_shifted = dead_code;
        dead_code_shifted.line = Some(99);

        let next = sample_report(vec![
            secret_line_5,
            secret_line_12,
            ci_line_8,
            ci_line_20,
            dead_code_shifted,
        ]);
        let outcome = apply_policy(next, &PolicyConfig::default(), Some(&loaded), "2026-06-01");
        assert_eq!(outcome.suppressed_by_baseline, 3);
        assert_eq!(outcome.report.findings.len(), 2);
        assert_eq!(outcome.report.findings[0].code, "KEEN007");
        assert_eq!(outcome.report.findings[0].line, Some(12));
        assert_eq!(outcome.report.findings[1].code, "KEEN008");
        assert_eq!(outcome.report.findings[1].line, Some(20));
        assert!(!outcome.report.passed);

        // Old baseline files lacking `line` still deserialize cleanly and match line-less entries only.
        let legacy: BaselineFile = serde_json::from_str(
            r#"{"schema_version":"1.0","entries":[{"code":"KEEN007","file":"config.ts","symbol":"api-key"}]}"#,
        )
        .unwrap();
        assert_eq!(legacy.entries[0].line, None);
        let mut new_secret = sample_finding("KEEN007", "no-secrets", "config.ts", Some("api-key"));
        new_secret.line = Some(12);
        let legacy_outcome = apply_policy(
            sample_report(vec![new_secret]),
            &PolicyConfig::default(),
            Some(&legacy),
            "2026-06-01",
        );
        assert_eq!(legacy_outcome.suppressed_by_baseline, 0);
        assert_eq!(legacy_outcome.report.findings.len(), 1);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn civil_from_days_matches_known_utc_dates() {
        assert_eq!(days_to_ymd(0), "1970-01-01");
        assert_eq!(days_to_ymd(11_016), "2000-02-29");
        assert_eq!(days_to_ymd(19_782), "2024-02-29");
        assert_eq!(days_to_ymd(20_818), "2026-12-31");

        let today = current_date_ymd();
        assert_eq!(today.len(), 10);
        assert_eq!(&today[4..5], "-");
        assert_eq!(&today[7..8], "-");
    }

    #[test]
    fn baseline_omits_line_for_keen013_typosquats() {
        let mut finding = sample_finding(
            "KEEN013",
            "dependency-review",
            "package.json",
            Some("typosquat:expresz"),
        );
        finding.line = Some(14);
        let entry = BaselineEntry::from_finding(&finding);
        assert_eq!(entry.line, None);
        assert_eq!(entry.symbol.as_deref(), Some("typosquat:expresz"));
    }

    #[test]
    fn unconfigured_slop_warnings_stay_warn_while_other_warnings_default_to_error() {
        let warn_finding = |code: &str, check: &str| {
            let mut f = sample_finding(code, check, "src/app.ts", Some("sym"));
            f.severity = Severity::Warning;
            f
        };

        let report = sample_report(vec![
            warn_finding("KEEN008", "ci-supply-chain"),
            warn_finding("KEEN020", "type-escape"),
            warn_finding("KEEN021", "swallowed-errors"),
            warn_finding("KEEN022", "over-mocking"),
            warn_finding("KEEN023", "diff-size"),
            warn_finding("KEEN024", "strictness-weakening"),
            warn_finding("KEEN025", "unvalidated-parse"),
            warn_finding("KEEN014", "test-integrity"),
            warn_finding("KEEN018", "silenced-checks"),
            warn_finding("KEEN_PLUGIN", "plugin:ruff"),
        ]);

        let outcome = apply_policy(report, &PolicyConfig::default(), None, "2026-06-01");
        assert!(!outcome.report.passed);
        assert_eq!(outcome.report.summary.warnings, 7);
        assert_eq!(outcome.report.summary.errors, 3);

        let by_code: BTreeMap<&str, Severity> = outcome
            .report
            .findings
            .iter()
            .map(|f| (f.code.as_str(), f.severity))
            .collect();
        for code in [
            "KEEN008", "KEEN020", "KEEN021", "KEEN022", "KEEN023", "KEEN024", "KEEN025",
        ] {
            assert_eq!(by_code.get(code), Some(&Severity::Warning), "code={code}");
        }
        for code in ["KEEN014", "KEEN018", "KEEN_PLUGIN"] {
            assert_eq!(by_code.get(code), Some(&Severity::Error), "code={code}");
        }
    }

    #[test]
    fn unconfigured_keen017_warning_stays_warn_unless_escalated() {
        let mut warning = sample_finding("KEEN017", "python-analyzers", "src/app.py", Some("ruff"));
        warning.severity = Severity::Warning;

        let default_outcome = apply_policy(
            sample_report(vec![warning.clone()]),
            &PolicyConfig::default(),
            None,
            "2026-06-01",
        );
        assert!(default_outcome.report.passed);
        assert_eq!(default_outcome.report.summary.warnings, 1);
        assert_eq!(default_outcome.report.summary.errors, 0);
        assert_eq!(default_outcome.report.findings[0].severity, Severity::Warning);

        for key in ["KEEN017", "python-analyzers"] {
            let policy = PolicyConfig {
                rules: BTreeMap::from([(key.to_string(), RuleLevel::Error)]),
                ..Default::default()
            };
            let outcome = apply_policy(
                sample_report(vec![warning.clone()]),
                &policy,
                None,
                "2026-06-01",
            );
            assert!(!outcome.report.passed, "key={key}");
            assert_eq!(outcome.report.summary.errors, 1, "key={key}");
            assert_eq!(outcome.report.summary.warnings, 0, "key={key}");
            assert_eq!(
                outcome.report.findings[0].severity,
                Severity::Error,
                "key={key}"
            );
        }
    }

    #[test]
    fn keen011_default_preserves_mixed_warning_and_error_and_promotion_escalates() {
        let mut destructive = sample_finding(
            "KEEN011",
            "backend-exposure",
            "migrations/001_drop.sql",
            Some("destructive-migration"),
        );
        destructive.severity = Severity::Warning;
        let rls_disabled = sample_finding(
            "KEEN011",
            "backend-exposure",
            "supabase/migrations/002.sql",
            Some("rls-disabled"),
        );

        let report = sample_report(vec![destructive.clone(), rls_disabled.clone()]);
        let default_outcome = apply_policy(report, &PolicyConfig::default(), None, "2026-06-01");
        assert!(!default_outcome.report.passed);
        assert_eq!(default_outcome.report.summary.warnings, 1);
        assert_eq!(default_outcome.report.summary.errors, 1);
        assert_eq!(default_outcome.report.findings[0].severity, Severity::Warning);
        assert_eq!(default_outcome.report.findings[1].severity, Severity::Error);

        let promoted_policy = PolicyConfig {
            rules: BTreeMap::from([("KEEN011".to_string(), RuleLevel::Error)]),
            ..Default::default()
        };
        let promoted = apply_policy(
            sample_report(vec![destructive, rls_disabled]),
            &promoted_policy,
            None,
            "2026-06-01",
        );
        assert!(!promoted.report.passed);
        assert_eq!(promoted.report.summary.warnings, 0);
        assert_eq!(promoted.report.summary.errors, 2);
    }
}
