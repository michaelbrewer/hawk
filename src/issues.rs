use crate::report::{CheckReport, Finding};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueDraft {
    /// Deterministic deduplication key embedded in the issue body (`<!-- keenrule-issue-key: ... -->`).
    pub key: String,
    pub title: String,
    pub labels: Vec<String>,
    pub body: String,
    pub finding_count: usize,
}

#[derive(Debug, Clone)]
pub struct CreateSummary {
    pub created: Vec<String>,
    pub skipped_duplicates: Vec<String>,
}

/// Groups findings into concise, agent-ready GitHub issues (one per `(check, scope)` group).
pub fn build_issue_drafts(report: &CheckReport, max_issues: usize) -> Vec<IssueDraft> {
    let mut groups: BTreeMap<(String, String), Vec<&Finding>> = BTreeMap::new();
    for f in &report.findings {
        let scope = scope_dir(&f.file);
        groups
            .entry((f.check.clone(), scope))
            .or_default()
            .push(f);
    }

    let mut drafts = Vec::new();
    for ((check, scope), items) in groups {
        let key = format!("keenrule:{check}:{scope}");
        let n = items.len();
        let plural = if n == 1 { "" } else { "s" };
        let title = match check.as_str() {
            "dead-code" => format!("[keenrule] Clean up {n} unused symbol{plural} in `{scope}`"),
            "require-assertions" => {
                format!("[keenrule] Add meaningful assertions to {n} test{plural} in `{scope}`")
            }
            "no-secrets" => {
                format!("[keenrule] Remove {n} hardcoded secret{plural} in `{scope}`")
            }
            "no-removed-tests" => {
                format!("[keenrule] Restore {n} removed or skipped test{plural} in `{scope}`")
            }
            "require-tests" => {
                format!("[keenrule] Add missing test coverage for {n} file{plural} in `{scope}`")
            }
            _ => format!("[keenrule] Resolve {n} `{check}` finding{plural} in `{scope}`"),
        };

        let mut labels = vec!["keenrule".to_string(), "agent-ready".to_string()];
        let check_label = match check.as_str() {
            "dead-code" => "dead-code",
            "no-secrets" | "backend-exposure" | "agent-config" | "dependency-review" => "security",
            "require-tests" | "no-removed-tests" | "require-assertions" | "test-integrity"
            | "test-settings" | "test-special-casing" => "testing",
            _ => "guardrail",
        };
        labels.push(check_label.to_string());

        let mut body = String::new();
        body.push_str(&format!("<!-- keenrule-issue-key: {key} -->\n"));
        body.push_str("## Summary\n\n");
        body.push_str(&format!(
            "Detected **{n}** `{check}` finding{plural} in `{scope}` via `keenrule` (scanned {} files in {} ms; estimated ~{} tokens saved vs. full LLM scan).\n\n",
            report.files_scanned, report.elapsed_ms, report.tokens_saved_estimate
        ));

        body.push_str("## Findings & Required Fixes\n\n");
        for (i, f) in items.iter().enumerate() {
            let loc = match f.line {
                Some(l) => format!("{}:{l}", f.file),
                None => f.file.clone(),
            };
            let sym = f
                .symbol
                .as_deref()
                .map(|s| format!(" (`{s}`)"))
                .unwrap_or_default();
            body.push_str(&format!(
                "{}. **{}** `{loc}`{sym}\n   - **Problem:** {}\n   - **Action:** {}\n",
                i + 1,
                f.code,
                f.message,
                f.fix
            ));
        }

        body.push_str("\n## Agent Execution Checklist\n\n");
        body.push_str("- [ ] Verify each flagged symbol/test against real callers (skip and add `keenrule:ignore` with justification if genuinely invoked dynamically).\n");
        body.push_str("- [ ] Apply the minimal fix without deleting or skipping existing tests.\n");
        body.push_str("- [ ] Run the repository test suite and confirm `keenrule check --base origin/main` passes with `0` errors.\n");

        drafts.push(IssueDraft {
            key,
            title,
            labels,
            body,
            finding_count: n,
        });

        if max_issues > 0 && drafts.len() >= max_issues {
            break;
        }
    }

    drafts
}

/// Formats issue drafts as readable Markdown (for dry-run review or piping to an agent).
pub fn render_markdown(drafts: &[IssueDraft]) -> String {
    if drafts.is_empty() {
        return "No guardrail findings — 0 GitHub issues to generate.\n".to_string();
    }
    let mut out = String::new();
    for (idx, d) in drafts.iter().enumerate() {
        if idx > 0 {
            out.push_str("\n---\n\n");
        }
        out.push_str(&format!("# Issue {}: {}\n", idx + 1, d.title));
        out.push_str(&format!("**Labels:** `{}`\n\n", d.labels.join("`, `")));
        out.push_str(&d.body);
    }
    out
}

/// Creates deduplicated GitHub issues using the local `gh` CLI (skips any open issue with matching `keenrule-issue-key`).
pub fn create_github_issues(
    drafts: &[IssueDraft],
    repo: Option<&str>,
    extra_labels: &[String],
) -> Result<CreateSummary, String> {
    let existing_keys = fetch_existing_keys(repo)?;
    let mut summary = CreateSummary {
        created: Vec::new(),
        skipped_duplicates: Vec::new(),
    };

    for draft in drafts {
        if existing_keys.contains(&draft.key) {
            summary.skipped_duplicates.push(draft.title.clone());
            continue;
        }

        let mut cmd = Command::new("gh");
        cmd.args(["issue", "create", "--title", &draft.title, "--body", &draft.body]);
        if let Some(r) = repo {
            cmd.args(["--repo", r]);
        }
        for label in draft.labels.iter().chain(extra_labels.iter()) {
            cmd.args(["--label", label]);
        }

        let out = cmd
            .output()
            .map_err(|e| format!("failed to run `gh issue create` (is GitHub CLI `gh` installed?): {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("`gh issue create` failed for '{}': {err}", draft.title));
        }
        let url = String::from_utf8_lossy(&out.stdout).trim().to_string();
        summary.created.push(url);
    }

    Ok(summary)
}

/// Creates deduplicated Linear issues via Linear's GraphQL API (`LINEAR_API_KEY` env var).
/// Uses `curl` to avoid bundling an HTTP/TLS stack into the core Rust binary.
pub fn create_linear_issues(
    drafts: &[IssueDraft],
    team_id: &str,
) -> Result<CreateSummary, String> {
    let api_key = std::env::var("LINEAR_API_KEY")
        .map_err(|_| "LINEAR_API_KEY environment variable is required for `--provider linear --create`".to_string())?;
    let existing_keys = fetch_existing_linear_keys(&api_key, team_id)?;
    let mut summary = CreateSummary {
        created: Vec::new(),
        skipped_duplicates: Vec::new(),
    };

    for draft in drafts {
        if existing_keys.contains(&draft.key) {
            summary.skipped_duplicates.push(draft.title.clone());
            continue;
        }
        let payload = serde_json::json!({
            "query": "mutation IssueCreate($input: IssueCreateInput!) { issueCreate(input: $input) { success issue { identifier url } } }",
            "variables": {
                "input": {
                    "teamId": team_id,
                    "title": draft.title,
                    "description": draft.body,
                }
            }
        });
        let resp = linear_graphql(&api_key, &payload)?;
        let url = resp["data"]["issueCreate"]["issue"]["url"]
            .as_str()
            .ok_or_else(|| format!("Linear API error creating '{}': {resp}", draft.title))?;
        summary.created.push(url.to_string());
    }

    Ok(summary)
}

fn fetch_existing_linear_keys(api_key: &str, team_id: &str) -> Result<HashSet<String>, String> {
    let payload = serde_json::json!({
        "query": "query OpenIssues($teamId: String!) { team(id: $teamId) { issues(first: 200, filter: { state: { type: { nin: [\"completed\", \"canceled\"] } } }) { nodes { description } } } }",
        "variables": { "teamId": team_id }
    });
    let resp = linear_graphql(api_key, &payload)?;
    let mut keys = HashSet::new();
    if let Some(nodes) = resp["data"]["team"]["issues"]["nodes"].as_array() {
        for node in nodes {
            if let Some(desc) = node["description"].as_str()
                && let Some(k) = extract_issue_key(desc)
            {
                keys.insert(k);
            }
        }
    }
    Ok(keys)
}

fn linear_graphql(api_key: &str, payload: &serde_json::Value) -> Result<serde_json::Value, String> {
    use std::io::Write;
    use std::process::Stdio;

    let body = serde_json::to_string(payload)
        .map_err(|e| format!("failed to serialize Linear GraphQL payload: {e}"))?;
    let body_path = std::env::temp_dir().join(format!(
        "keenrule_linear_body_{}.json",
        std::process::id()
    ));
    std::fs::write(&body_path, &body)
        .map_err(|e| format!("failed to stage Linear GraphQL body: {e}"))?;

    // Pass Authorization header via `curl -K -` stdin so API keys never appear in argv / `ps aux`.
    let mut child = Command::new("curl")
        .args([
            "-sS",
            "--fail-with-body",
            "-K",
            "-",
            "-X",
            "POST",
            "https://api.linear.app/graphql",
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            &format!("@{}", body_path.display()),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            let _ = std::fs::remove_file(&body_path);
            format!("failed to execute curl for Linear API: {e}")
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        let escaped = api_key.replace('\\', "\\\\").replace('"', "\\\"");
        let _ = writeln!(stdin, "header = \"Authorization: {escaped}\"");
    }
    let out = child.wait_with_output().map_err(|e| {
        let _ = std::fs::remove_file(&body_path);
        format!("failed waiting for curl Linear API response: {e}")
    })?;
    let _ = std::fs::remove_file(&body_path);

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let resp = String::from_utf8_lossy(&out.stdout);
        return Err(format!("Linear GraphQL request failed: {err} {resp}"));
    }
    serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("invalid JSON response from Linear API: {e}"))
}

fn fetch_existing_keys(repo: Option<&str>) -> Result<HashSet<String>, String> {
    let mut cmd = Command::new("gh");
    cmd.args([
        "issue",
        "list",
        "--state",
        "open",
        "--limit",
        "200",
        "--json",
        "body",
    ]);
    if let Some(r) = repo {
        cmd.args(["--repo", r]);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("failed to run `gh issue list` (is GitHub CLI `gh` installed?): {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("`gh issue list` failed: {err}"));
    }
    let parsed: Vec<serde_json::Value> = serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("failed to parse `gh issue list` JSON: {e}"))?;

    let mut keys = HashSet::new();
    for item in parsed {
        if let Some(body) = item.get("body").and_then(|v| v.as_str())
            && let Some(k) = extract_issue_key(body)
        {
            keys.insert(k);
        }
    }
    Ok(keys)
}

fn extract_issue_key(body: &str) -> Option<String> {
    let marker = "<!-- keenrule-issue-key:";
    let start = body.find(marker)? + marker.len();
    let end = body[start..].find("-->")?;
    let key = body[start..start + end].trim();
    if key.is_empty() {
        None
    } else {
        Some(key.to_string())
    }
}

fn scope_dir(rel_path: &str) -> String {
    let parts: Vec<&str> = rel_path.split('/').collect();
    match parts.len() {
        0 | 1 => "root".to_string(),
        2 => parts[0].to_string(),
        _ => format!("{}/{}", parts[0], parts[1]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{ReportSummary, Severity};

    fn sample_report() -> CheckReport {
        CheckReport {
            schema_version: "1.0".into(),
            tool: "keenrule".into(),
            repo_name: "demo".into(),
            base_ref: Some("HEAD".into()),
            passed: false,
            elapsed_ms: 42,
            files_scanned: 100,
            bytes_scanned: 400_000,
            tokens_saved_estimate: 100_000,
            languages_detected: vec!["typescript".into()],
            checks_run: vec!["dead-code".into(), "require-assertions".into()],
            summary: ReportSummary::default(),
            findings: vec![
                Finding {
                    code: "KEEN006".into(),
                    check: "dead-code".into(),
                    severity: Severity::Error,
                    language: Some("typescript".into()),
                    file: "packages/brand/src/index.ts".into(),
                    line: Some(31),
                    symbol: Some("defaultBrandTheme".into()),
                    message: "Symbol 'defaultBrandTheme' appears to be dead code.".into(),
                    fix: "Remove or wire up defaultBrandTheme.".into(),
                    docs_url: None,
                },
                Finding {
                    code: "KEEN004".into(),
                    check: "require-assertions".into(),
                    severity: Severity::Error,
                    language: Some("typescript".into()),
                    file: "supabase/tests/checkin.test.ts".into(),
                    line: Some(34),
                    symbol: Some("setup gathering".into()),
                    message: "Test has no assertions.".into(),
                    fix: "Add assertions or convert to before().".into(),
                    docs_url: None,
                },
            ],
        }
        .finalize()
    }

    #[test]
    fn groups_findings_into_deduped_agent_ready_issues() {
        let drafts = build_issue_drafts(&sample_report(), 10);
        assert_eq!(drafts.len(), 2);
        assert_eq!(drafts[0].key, "keenrule:dead-code:packages/brand");
        assert!(drafts[0].title.contains("packages/brand"));
        assert!(drafts[0].body.contains("<!-- keenrule-issue-key: keenrule:dead-code:packages/brand -->"));
        assert!(drafts[0].body.contains("Agent Execution Checklist"));
        assert_eq!(extract_issue_key(&drafts[0].body).as_deref(), Some("keenrule:dead-code:packages/brand"));
    }

    #[test]
    fn respects_max_issues_limit_and_renders_markdown() {
        let drafts = build_issue_drafts(&sample_report(), 1);
        assert_eq!(drafts.len(), 1);
        let md = render_markdown(&drafts);
        assert!(md.contains("# Issue 1:"));
        assert!(md.contains("agent-ready"));
    }
}
