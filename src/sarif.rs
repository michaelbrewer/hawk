use crate::report::{CheckReport, Severity};
use serde::Serialize;
use std::collections::BTreeMap;

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const SARIF_VERSION: &str = "2.1.0";
pub const RULE_DOC_BASE_URL: &str = "https://michaelbrewer.github.io/keenrule/rules/";

#[derive(Serialize)]
struct SarifLog {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun>,
}

#[derive(Serialize)]
struct SarifRun {
    tool: SarifTool,
    results: Vec<SarifResult>,
}

#[derive(Serialize)]
struct SarifTool {
    driver: SarifDriver,
}

#[derive(Serialize)]
struct SarifDriver {
    name: &'static str,
    version: &'static str,
    rules: Vec<SarifRule>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRule {
    id: String,
    name: String,
    short_description: SarifMessage,
    help_uri: String,
    default_configuration: SarifRuleConfig,
}

#[derive(Serialize)]
struct SarifRuleConfig {
    level: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult {
    rule_id: String,
    level: &'static str,
    message: SarifMessage,
    locations: Vec<SarifLocation>,
}

#[derive(Serialize)]
struct SarifMessage {
    text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation {
    physical_location: SarifPhysicalLocation,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation {
    artifact_location: SarifArtifactLocation,
    #[serde(skip_serializing_if = "Option::is_none")]
    region: Option<SarifRegion>,
}

#[derive(Serialize)]
struct SarifArtifactLocation {
    uri: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRegion {
    start_line: usize,
}

fn severity_to_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => "error",
        Severity::Warning => "warning",
    }
}

fn rule_description(code: &str, check: &str) -> String {
    match code {
        "KEEN001" => "Source file changes must have corresponding tests".to_string(),
        "KEEN002" => "Existing tests must not be removed without replacement".to_string(),
        "KEEN003" => "Existing tests must not be disabled or skipped".to_string(),
        "KEEN004" => "Test functions must contain meaningful assertions".to_string(),
        "KEEN005" => "Test functions must not rely solely on tautological assertions".to_string(),
        "KEEN006" => "Dead or unused code detected".to_string(),
        "KEEN007" => "Hardcoded secret or credential detected".to_string(),
        "KEEN008" => {
            "CI/CD, container, or Kubernetes supply-chain security risk detected".to_string()
        }
        "KEEN009" => "Diff line coverage below configured threshold".to_string(),
        "KEEN010" => "Keenrule policy, baseline, suppression, or runner tampering detected".to_string(),
        "KEEN011" => "Backend exposure risk such as public secret env vars, client service-role keys, missing RLS, open Firebase rules, or destructive SQL migrations".to_string(),
        "KEEN012" => "Newly added MCP server, agent skill, removed deny rule, or loosened permission/sandbox setting detected".to_string(),
        "KEEN013" => "Likely typosquat package detected".to_string(),
        "KEEN014" => {
            "Existing tests must not be weakened, xfailed, or lose parametrize cases".to_string()
        }
        "KEEN015" => {
            "Pytest, coverage, or conftest settings must not hide existing tests".to_string()
        }
        "KEEN016" => "Production code must not special-case tests".to_string(),
        "KEEN017" => "New Ruff, ty, or other Python analyzer findings".to_string(),
        "KEEN018" => "New suppressions or weakened Python tool configuration".to_string(),
        "KEEN020" => {
            "Type-escape hatch added (as any, ts-ignore, eslint-disable, or equivalent)".to_string()
        }
        "KEEN021" => "Swallowed error: empty catch, except pass, or ignored Go error".to_string(),
        "KEEN022" => {
            "Over-mocked test: module under test mocked or mock-to-assertion ratio too high"
                .to_string()
        }
        "KEEN023" => "Diff exceeds the configured review size threshold".to_string(),
        "KEEN024" => "Compiler or type-checker strictness was weakened".to_string(),
        "KEEN025" => "Boundary parse asserted to a type without schema validation".to_string(),
        _ => format!("Keenrule guardrail check: {check}"),
    }
}

/// Canonical anchor slug on `website/rules.md` for a built-in rule code or `KEEN_PLUGIN*`.
/// Never change an existing anchor without preserving an alias on `website/rules.md`.
// Parsed by scripts/check-site-rules.py
pub fn rule_doc_anchor(code: &str) -> Option<&'static str> {
    let normalized = code.trim().to_ascii_uppercase();
    match normalized.as_str() {
        "KEEN001" => Some("keen001-require-tests"),
        "KEEN002" | "KEEN003" => Some("keen002-and-keen003-no-removed-tests"),
        "KEEN004" | "KEEN005" => Some("keen004-and-keen005-require-assertions"),
        "KEEN006" => Some("keen006-dead-code"),
        "KEEN007" => Some("keen007-no-secrets"),
        "KEEN008" => Some("keen008-ci-supply-chain"),
        "KEEN009" => Some("keen009-diff-coverage"),
        "KEEN010" => Some("keen010-tamper-detection"),
        "KEEN011" => Some("keen011-backend-exposure"),
        "KEEN012" => Some("keen012-agent-config"),
        "KEEN013" => Some("keen013-dependency-review"),
        "KEEN014" => Some("keen014-test-integrity"),
        "KEEN015" => Some("keen015-test-settings"),
        "KEEN016" => Some("keen016-test-special-casing"),
        "KEEN017" => Some("keen017-python-analyzers"),
        "KEEN018" => Some("keen018-silenced-checks"),
        "KEEN020" => Some("keen020-type-escape"),
        "KEEN021" => Some("keen021-swallowed-errors"),
        "KEEN022" => Some("keen022-over-mocking"),
        "KEEN023" => Some("keen023-diff-size"),
        "KEEN024" => Some("keen024-strictness-weakening"),
        "KEEN025" => Some("keen025-unvalidated-parse"),
        "KEEN_PLUGIN" => Some("keen_plugin"),
        c if c.strip_prefix("KEEN_PLUGIN_").is_some_and(|rest| !rest.is_empty()) => {
            Some("keen_plugin")
        }
        _ => None,
    }
}

/// Canonical documentation URL for a Keenrule rule code.
pub fn rule_doc_url(code: &str) -> String {
    match rule_doc_anchor(code) {
        Some(anchor) => format!("{RULE_DOC_BASE_URL}#{anchor}"),
        None => RULE_DOC_BASE_URL.to_string(),
    }
}

/// Convert a `CheckReport` into a SARIF 2.1.0 JSON string.
pub fn to_sarif(report: &CheckReport) -> Result<String, String> {
    let mut rules_by_id: BTreeMap<String, SarifRule> = BTreeMap::new();
    let mut results = Vec::with_capacity(report.findings.len());

    for finding in &report.findings {
        let level = severity_to_level(finding.severity);

        rules_by_id
            .entry(finding.code.clone())
            .or_insert_with(|| SarifRule {
                id: finding.code.clone(),
                name: finding.check.clone(),
                short_description: SarifMessage {
                    text: rule_description(&finding.code, &finding.check),
                },
                help_uri: finding.resolved_docs_url().into_owned(),
                default_configuration: SarifRuleConfig { level },
            });

        let text = if finding.fix.is_empty() {
            finding.message.clone()
        } else {
            format!("{}\nFix: {}", finding.message, finding.fix)
        };

        let region = finding
            .line
            .filter(|&line| line > 0)
            .map(|start_line| SarifRegion { start_line });

        results.push(SarifResult {
            rule_id: finding.code.clone(),
            level,
            message: SarifMessage { text },
            locations: vec![SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation {
                        uri: finding.file.replace('\\', "/"),
                    },
                    region,
                },
            }],
        });
    }

    let log = SarifLog {
        schema: SARIF_SCHEMA,
        version: SARIF_VERSION,
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "keenrule",
                    version: env!("CARGO_PKG_VERSION"),
                    rules: rules_by_id.into_values().collect(),
                },
            },
            results,
        }],
    };

    serde_json::to_string_pretty(&log).map_err(|e| format!("failed to serialize SARIF: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{Finding, ReportSummary};
    use serde_json::Value;

    fn sample_report() -> CheckReport {
        CheckReport {
            schema_version: "1.0".to_string(),
            tool: "keenrule".to_string(),
            repo_name: "demo".to_string(),
            base_ref: Some("HEAD".to_string()),
            passed: false,
            elapsed_ms: 12,
            files_scanned: 3,
            bytes_scanned: 0,
            tokens_saved_estimate: 0,
            languages_detected: vec!["rust".to_string()],
            checks_run: vec!["no-secrets".to_string(), "dead-code".to_string()],
            summary: ReportSummary::default(),
            findings: vec![
                Finding {
                    code: "KEEN007".to_string(),
                    check: "no-secrets".to_string(),
                    severity: Severity::Error,
                    language: Some("rust".to_string()),
                    file: "src/auth.rs".to_string(),
                    line: Some(42),
                    symbol: Some("aws-access-key".to_string()),
                    message: "Hardcoded AWS Access Key ID detected (AKIA****) at src/auth.rs:42"
                        .to_string(),
                    fix: "Remove hardcoded AWS Access Key ID at src/auth.rs:42, rotate the credential if exposed, and load it from an environment variable or secret manager instead."
                        .to_string(),
                    docs_url: None,
                },
                Finding {
                    code: "KEEN007".to_string(),
                    check: "no-secrets".to_string(),
                    severity: Severity::Error,
                    language: Some("rust".to_string()),
                    file: "src/client.rs".to_string(),
                    line: Some(10),
                    symbol: Some("github-token".to_string()),
                    message: "Hardcoded GitHub Token detected (ghp_****) at src/client.rs:10"
                        .to_string(),
                    fix: "Remove hardcoded GitHub Token at src/client.rs:10, rotate the credential if exposed, and load it from an environment variable or secret manager instead."
                        .to_string(),
                    docs_url: None,
                },
                Finding {
                    code: "KEEN004".to_string(),
                    check: "dead-code".to_string(),
                    severity: Severity::Warning,
                    language: Some("rust".to_string()),
                    file: "src/util.rs".to_string(),
                    line: Some(7),
                    symbol: Some("unused_helper".to_string()),
                    message: "Unused function `unused_helper`".to_string(),
                    fix: "Remove `unused_helper` or call it where needed.".to_string(),
                    docs_url: None,
                },
            ],
        }
        .finalize()
    }

    #[test]
    fn emits_valid_sarif_2_1_0_json() {
        let json = to_sarif(&sample_report()).expect("SARIF serialization should succeed");
        let v: Value = serde_json::from_str(&json).expect("output must be valid JSON");

        assert_eq!(v["$schema"], SARIF_SCHEMA);
        assert_eq!(v["version"], "2.1.0");

        let run = &v["runs"][0];
        assert_eq!(run["tool"]["driver"]["name"], "keenrule");
        assert_eq!(run["tool"]["driver"]["version"], env!("CARGO_PKG_VERSION"));

        // Rules must be deduplicated (2 unique codes from 3 findings).
        let rules = run["tool"]["driver"]["rules"]
            .as_array()
            .expect("rules array");
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["id"], "KEEN004");
        assert_eq!(
            rules[0]["helpUri"],
            "https://michaelbrewer.github.io/keenrule/rules/#keen004-and-keen005-require-assertions"
        );
        assert_eq!(rules[1]["id"], "KEEN007");
        assert_eq!(
            rules[1]["helpUri"],
            "https://michaelbrewer.github.io/keenrule/rules/#keen007-no-secrets"
        );

        let results = run["results"].as_array().expect("results array");
        assert_eq!(results.len(), 3);

        assert_eq!(results[0]["ruleId"], "KEEN007");
        assert_eq!(results[0]["level"], "error");
        let msg0 = results[0]["message"]["text"]
            .as_str()
            .expect("message text");
        assert!(msg0.contains("Hardcoded AWS Access Key ID"));
        assert!(msg0.contains("rotate the credential if exposed"));
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "src/auth.rs"
        );
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["region"]["startLine"],
            42
        );

        assert_eq!(results[2]["ruleId"], "KEEN004");
        assert_eq!(results[2]["level"], "warning");
        assert_eq!(
            results[2]["locations"][0]["physicalLocation"]["region"]["startLine"],
            7
        );
    }

    #[test]
    fn keen013_rule_describes_typosquats_only() {
        assert_eq!(
            rule_description("KEEN013", "dependency-review"),
            "Likely typosquat package detected"
        );
    }

    #[test]
    fn rule_doc_urls_cover_all_builtin_codes_plugins_and_unknown_fallback() {
        for n in 1..=25 {
            if n == 19 {
                assert_eq!(rule_doc_anchor("KEEN019"), None);
                assert_eq!(rule_doc_url("KEEN019"), RULE_DOC_BASE_URL);
                continue;
            }
            let code = format!("KEEN{n:03}");
            let anchor = rule_doc_anchor(&code).unwrap_or_else(|| panic!("missing anchor for {code}"));
            assert_eq!(rule_doc_url(&code), format!("{RULE_DOC_BASE_URL}#{anchor}"));
        }
        assert_eq!(
            rule_doc_url("KEEN_PLUGIN"),
            format!("{RULE_DOC_BASE_URL}#keen_plugin")
        );
        assert_eq!(
            rule_doc_url("KEEN_PLUGIN_SC2086"),
            format!("{RULE_DOC_BASE_URL}#keen_plugin")
        );
        assert_eq!(
            rule_doc_url("keen_plugin_pmd"),
            format!("{RULE_DOC_BASE_URL}#keen_plugin")
        );
        assert_eq!(rule_doc_anchor("KEEN_PLUGIN_"), None);
        assert_eq!(rule_doc_url("KEEN_PLUGIN_"), RULE_DOC_BASE_URL);
        assert_eq!(rule_doc_url("CUSTOM_RULE"), RULE_DOC_BASE_URL);
    }

    #[test]
    fn to_sarif_honors_custom_finding_docs_url() {
        let mut report = sample_report();
        report.findings = vec![Finding {
            code: "KEEN_PLUGIN_CUSTOM".to_string(),
            check: "plugin:custom".to_string(),
            severity: Severity::Warning,
            language: None,
            file: "src/app.rs".to_string(),
            line: Some(3),
            symbol: Some("CUSTOM".to_string()),
            message: "Custom rule triggered".to_string(),
            fix: "Resolve custom rule.".to_string(),
            docs_url: Some("https://example.com/rules/custom".to_string()),
        }];

        let json = to_sarif(&report).expect("SARIF serialization should succeed");
        let v: Value = serde_json::from_str(&json).expect("valid JSON");
        assert_eq!(
            v["runs"][0]["tool"]["driver"]["rules"][0]["helpUri"],
            "https://example.com/rules/custom"
        );
    }

    #[test]
    fn handles_empty_findings_and_missing_line() {
        let mut report = sample_report();
        report.findings = vec![Finding {
            code: "KEEN001".to_string(),
            check: "require-tests".to_string(),
            severity: Severity::Error,
            language: Some("rust".to_string()),
            file: "src/new_mod.rs".to_string(),
            line: None,
            symbol: None,
            message: "No tests found for src/new_mod.rs".to_string(),
            fix: "Add unit tests for src/new_mod.rs.".to_string(),
            docs_url: None,
        }];

        let json = to_sarif(&report).expect("SARIF serialization should succeed");
        let v: Value = serde_json::from_str(&json).expect("valid JSON");
        let phys = &v["runs"][0]["results"][0]["locations"][0]["physicalLocation"];
        assert_eq!(phys["artifactLocation"]["uri"], "src/new_mod.rs");
        assert!(phys.get("region").is_none());
    }
}
