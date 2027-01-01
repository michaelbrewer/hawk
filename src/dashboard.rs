use crate::report::CheckReport;
use std::borrow::Cow;
use std::fs;
use std::path::Path;

const REPORT_JSON_PLACEHOLDER: &str = "__KEENRULE_REPORT_JSON__";
const TITLE_PLACEHOLDER: &str = "__KEENRULE_TITLE__";

/// Renders a self-contained, offline-capable HTML5 dashboard for a [`CheckReport`].
pub fn render_html(report: &CheckReport) -> Result<String, String> {
    let prepared: Cow<'_, CheckReport> = if report
        .findings
        .iter()
        .any(|f| f.docs_url.as_deref().is_none_or(str::is_empty))
    {
        let mut cloned = report.clone();
        for f in &mut cloned.findings {
            if f.docs_url.as_deref().is_none_or(str::is_empty) {
                f.docs_url = Some(f.resolved_docs_url().into_owned());
            }
        }
        Cow::Owned(cloned)
    } else {
        Cow::Borrowed(report)
    };
    let safe_json = serialize_safe_json(&prepared)?;
    let title = format!("Keenrule Report — {}", escape_html(&prepared.repo_name));

    Ok(DASHBOARD_TEMPLATE
        .replace(TITLE_PLACEHOLDER, &title)
        .replace(REPORT_JSON_PLACEHOLDER, &safe_json))
}

/// Renders and writes the HTML dashboard to `out_path`, creating parent directories if needed.
pub fn write_dashboard(report: &CheckReport, out_path: &Path) -> Result<(), String> {
    let html = render_html(report)?;
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "failed to create dashboard directory {}: {e}",
                parent.display()
            )
        })?;
    }
    fs::write(out_path, html)
        .map_err(|e| format!("failed to write dashboard to {}: {e}", out_path.display()))
}

fn serialize_safe_json(report: &CheckReport) -> Result<String, String> {
    let json = serde_json::to_string(report)
        .map_err(|e| format!("failed to serialize CheckReport: {e}"))?;
    // Prevent embedded JSON from prematurely closing <script> or injecting HTML comments / JS line separators.
    Ok(json
        .replace("</", "<\\/")
        .replace("<!--", "\\u003c!--")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029"))
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

const DASHBOARD_TEMPLATE: &str = include_str!("dashboard.html");

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{Finding, ReportSummary, Severity};

    fn sample_report() -> CheckReport {
        CheckReport {
            schema_version: "1.0".into(),
            tool: "keenrule 0.1.0".into(),
            repo_name: "acme/<script>repo".into(),
            base_ref: Some("HEAD".into()),
            passed: false,
            elapsed_ms: 42,
            files_scanned: 12,
            bytes_scanned: 0,
            tokens_saved_estimate: 0,
            languages_detected: vec!["TypeScript".into(), "Rust".into()],
            checks_run: vec![
                "require-tests".into(),
                "no-removed-tests".into(),
                "require-assertions".into(),
                "dead-code".into(),
            ],
            summary: ReportSummary::default(),
            findings: vec![Finding {
                code: "KEEN004".into(),
                check: "require-assertions".into(),
                severity: Severity::Error,
                language: Some("TypeScript".into()),
                file: "src/pay.test.ts".into(),
                line: Some(14),
                symbol: Some("charges card </script>".into()),
                message: "Test has no assertion".into(),
                fix: "Add expect(result).toBe(true) inside the test.".into(),
                docs_url: None,
            }],
        }
        .finalize()
    }

    #[test]
    fn renders_self_contained_html_and_escapes_script_tag() {
        let html = render_html(&sample_report()).expect("render should succeed");
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("<title>Keenrule Report — acme/&lt;script&gt;repo</title>"));
        assert!(html.contains("#060d1c") && html.contains("#0ed2dc") && html.contains("#f25422"));
        assert!(html.contains(r"<\/script>"));
        assert!(html.contains(
            "Do not delete/skip tests, weaken CI/config strictness, or add suppressions to bypass findings."
        ));
        assert!(html.contains("Rule docs:"));
        assert!(html.contains(
            "https://michaelbrewer.github.io/keenrule/rules/#keen004-and-keen005-require-assertions"
        ));
        // Only the two intentional closing script tags should exist in the entire document.
        assert_eq!(html.matches("</script>").count(), 2);
    }

    #[test]
    fn writes_dashboard_file_to_disk() {
        let dir = std::env::temp_dir().join("keenrule-dashboard-test");
        let path = dir.join("nested").join("report.html");
        write_dashboard(&sample_report(), &path).expect("write should succeed");
        let content = fs::read_to_string(&path).expect("file should be readable");
        assert!(content.contains("KEEN004"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn render_html_populates_docs_url_for_unfinalized_findings() {
        let mut report = sample_report();
        report.findings[0].docs_url = None;
        let html = render_html(&report).expect("render should succeed");
        assert!(html.contains(
            r#""docs_url":"https://michaelbrewer.github.io/keenrule/rules/#keen004-and-keen005-require-assertions""#
        ));
    }
}
