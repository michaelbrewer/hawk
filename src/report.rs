use serde::{Deserialize, Serialize};
use std::borrow::Cow;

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docs_url: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
}

impl Finding {
    pub fn resolved_docs_url(&self) -> Cow<'_, str> {
        match self.docs_url.as_deref() {
            Some(url) if !url.is_empty() => Cow::Borrowed(url),
            _ => Cow::Owned(crate::sarif::rule_doc_url(&self.code)),
        }
    }
}

impl CheckReport {
    pub fn finalize(mut self) -> Self {
        let mut summary = ReportSummary {
            total_findings: self.findings.len(),
            ..ReportSummary::default()
        };
        for f in &mut self.findings {
            if f.docs_url.as_deref().is_none_or(str::is_empty) {
                f.docs_url = Some(crate::sarif::rule_doc_url(&f.code));
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finalize_populates_docs_url_and_preserves_explicit_and_legacy_json() {
        let report = CheckReport {
            schema_version: "1.0".to_string(),
            tool: "keenrule".to_string(),
            repo_name: "demo".to_string(),
            base_ref: None,
            passed: true,
            elapsed_ms: 1,
            files_scanned: 1,
            bytes_scanned: 0,
            tokens_saved_estimate: 0,
            languages_detected: vec![],
            checks_run: vec![],
            summary: ReportSummary::default(),
            findings: vec![
                Finding {
                    code: "KEEN006".to_string(),
                    check: "dead-code".to_string(),
                    severity: Severity::Error,
                    language: None,
                    file: "src/a.rs".to_string(),
                    line: Some(1),
                    symbol: Some("unused".to_string()),
                    message: "dead".to_string(),
                    fix: "delete".to_string(),
                    docs_url: None,
                },
                Finding {
                    code: "KEEN_PLUGIN_CUSTOM".to_string(),
                    check: "plugin:custom".to_string(),
                    severity: Severity::Warning,
                    language: None,
                    file: "src/b.rs".to_string(),
                    line: None,
                    symbol: None,
                    message: "custom".to_string(),
                    fix: "fix".to_string(),
                    docs_url: Some("https://example.com/custom".to_string()),
                },
            ],
        }
        .finalize();

        assert_eq!(
            report.findings[0].docs_url.as_deref(),
            Some("https://michaelbrewer.github.io/keenrule/rules/#keen006-dead-code")
        );
        assert_eq!(
            report.findings[1].docs_url.as_deref(),
            Some("https://example.com/custom")
        );

        let legacy = r#"{"code":"KEEN001","check":"require-tests","severity":"error","language":null,"file":"a.rs","line":null,"symbol":null,"message":"m","fix":"f"}"#;
        let parsed: Finding = serde_json::from_str(legacy).expect("legacy Finding deserializes");
        assert_eq!(parsed.docs_url, None);
        assert_eq!(
            parsed.resolved_docs_url(),
            "https://michaelbrewer.github.io/keenrule/rules/#keen001-require-tests"
        );
        let mut empty_url = parsed;
        empty_url.docs_url = Some(String::new());
        assert_eq!(
            empty_url.resolved_docs_url(),
            "https://michaelbrewer.github.io/keenrule/rules/#keen001-require-tests"
        );
    }
}
