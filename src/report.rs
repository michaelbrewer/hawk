use serde::{Deserialize, Serialize};

/// Canonical JSON report schema shared by the CLI (`--format json`),
/// the local static HTML dashboard (`keenrule check --dashboard`), and any
/// future commercial hosted ingestion API (`POST /v1/reports`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckReport {
    pub schema_version: String,
    pub tool: String,
    pub repo_name: String,
    pub base_ref: Option<String>,
    pub passed: bool,
    pub elapsed_ms: u128,
    pub files_scanned: usize,
    #[serde(default)]
    pub bytes_scanned: u64,
    #[serde(default)]
    pub tokens_saved_estimate: u64,
    pub languages_detected: Vec<String>,
    pub checks_run: Vec<String>,
    pub summary: ReportSummary,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReportSummary {
    pub total_findings: usize,
    pub errors: usize,
    pub warnings: usize,
    pub by_check: std::collections::BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// Stable rule code: KEEN001..KEEN018, KEEN020..KEEN025, or KEEN_PLUGIN[_<RULE_ID>]
    pub code: String,
    /// Check name: require-tests, no-removed-tests, require-assertions, dead-code, no-secrets, ci-supply-chain, diff-coverage, tamper-detection, backend-exposure, agent-config, dependency-review, test-integrity, test-settings, test-special-casing, python-analyzers, silenced-checks, type-escape, swallowed-errors, over-mocking, diff-size, strictness-weakening, unvalidated-parse, plugin:<name>
    pub check: String,
    pub severity: Severity,
    pub language: Option<String>,
    pub file: String,
    pub line: Option<usize>,
    pub symbol: Option<String>,
    pub message: String,
    /// Actionable resolution step written specifically so an AI coding agent knows what to do next.
    pub fix: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
}

impl CheckReport {
    pub fn finalize(mut self) -> Self {
        let mut summary = ReportSummary {
            total_findings: self.findings.len(),
            ..ReportSummary::default()
        };
        for f in &self.findings {
            match f.severity {
                Severity::Error => summary.errors += 1,
                Severity::Warning => summary.warnings += 1,
            }
            *summary.by_check.entry(f.check.clone()).or_insert(0) += 1;
        }
        self.passed = summary.errors == 0;
        self.summary = summary;
        self
    }
}
