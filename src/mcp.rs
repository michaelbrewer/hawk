use crate::checks::CheckOptions;
use crate::config::Config;
use crate::git;
use crate::lang::LanguageRegistry;
use crate::report::{CheckReport, Severity};
use serde_json::{Map, Value, json};
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

const PROTOCOL_VERSION: &str = "2024-11-05";

const ERR_PARSE: i64 = -32700;
const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const ERR_INVALID_PARAMS: i64 = -32602;

/// Run a newline-delimited JSON-RPC 2.0 MCP server over stdin/stdout until EOF.
pub fn run_stdio_server() -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line_res in stdin.lock().lines() {
        let line = line_res.map_err(|e| format!("failed to read from stdin: {e}"))?;
        if let Some(response) = handle_jsonrpc_line(&line)
            && let Err(e) = writeln!(out, "{response}").and_then(|()| out.flush())
        {
            if e.kind() == io::ErrorKind::BrokenPipe {
                return Ok(());
            }
            return Err(format!("failed to write to stdout: {e}"));
        }
    }

    Ok(())
}

/// Handle a single JSON-RPC 2.0 line and return an optional serialized JSON response line.
/// Returns `None` for blank lines and notifications.
pub fn handle_jsonrpc_line(line: &str) -> Option<String> {
    if line.trim().is_empty() {
        return None;
    }

    let req: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => return Some(error_response(Value::Null, ERR_PARSE, format!("Parse error: {e}"))),
    };

    let Some(obj) = req.as_object() else {
        return Some(error_response(
            Value::Null,
            ERR_INVALID_REQUEST,
            "Invalid Request: expected JSON object".to_string(),
        ));
    };

    let id = obj.get("id").cloned();

    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(error_response(
            id.unwrap_or(Value::Null),
            ERR_INVALID_REQUEST,
            "Invalid Request: missing string 'method'".to_string(),
        ));
    };

    if method == "notifications/initialized" || method.starts_with("notifications/") {
        return None;
    }

    // Per JSON-RPC 2.0, messages without an `id` are notifications and receive no response.
    let id = id?;

    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {
                "tools": {}
            },
            "serverInfo": {
                "name": "keenrule",
                "version": env!("CARGO_PKG_VERSION")
            }
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(tools_list()),
        "tools/call" => handle_tools_call(obj.get("params")),
        _ => Err((ERR_METHOD_NOT_FOUND, format!("Method not found: {method}"))),
    };

    Some(match result {
        Ok(val) => ok_response(id, val),
        Err((code, msg)) => error_response(id, code, msg),
    })
}

fn ok_response(id: Value, result: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
    .to_string()
}

fn error_response(id: Value, code: i64, message: String) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
    .to_string()
}

fn check_input_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "path": {
                "type": "string",
                "description": "Repository or directory path to scan (default: \".\")"
            },
            "base": {
                "type": "string",
                "description": "Git ref to diff against (default: \"HEAD\")"
            },
            "all": {
                "type": "boolean",
                "description": "Scan all files in the repository instead of only git-changed files"
            },
            "staged": {
                "type": "boolean",
                "description": "Inspect staged git changes only"
            },
            "only": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Run only specific checks (require-tests, no-removed-tests, require-assertions, dead-code, no-secrets, ci-supply-chain, tamper-detection, backend-exposure, agent-config, dependency-review, test-integrity, test-settings, test-special-casing, python-analyzers, silenced-checks, type-escape, swallowed-errors, over-mocking, diff-size, strictness-weakening, unvalidated-parse)"
            },
            "skip": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Skip specific checks"
            }
        }
    })
}

fn tools_list() -> Value {
    let schema = check_input_schema();
    json!({
        "tools": [
            {
                "name": "keenrule_check",
                "description": "Run keenrule guardrails (require-tests, no-removed-tests, require-assertions, dead-code, no-secrets, ci-supply-chain, tamper-detection, backend-exposure, agent-config, dependency-review, test-integrity, test-settings, test-special-casing, python-analyzers, silenced-checks, type-escape, swallowed-errors, over-mocking, diff-size, strictness-weakening, unvalidated-parse) on a repository path, applying base-revision policy and baseline ratcheting.",
                "inputSchema": schema
            },
            {
                "name": "keenrule_languages",
                "description": "List all supported languages, file extensions, and frameworks/test runners (including custom languages/overrides from .keenrule.toml).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Optional repository directory or .keenrule.toml path to load custom languages/frameworks from (default: \".\")"
                        }
                    }
                }
            },
            {
                "name": "keenrule_review_prompt",
                "description": "Generate a deterministic cross-model Markdown review prompt containing the git diff summary, Keenrule guardrail findings with Agent Fix Prompts, and areas static checks could not judge.",
                "inputSchema": schema
            }
        ]
    })
}

fn handle_tools_call(params: Option<&Value>) -> Result<Value, (i64, String)> {
    let Some(params_obj) = params.and_then(Value::as_object) else {
        return Err((
            ERR_INVALID_PARAMS,
            "Invalid params: expected object with 'name'".to_string(),
        ));
    };

    let Some(name) = params_obj.get("name").and_then(Value::as_str) else {
        return Err((
            ERR_INVALID_PARAMS,
            "Invalid params: missing string 'name'".to_string(),
        ));
    };

    let empty = Map::new();
    let args = match params_obj.get("arguments") {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(map)) => map,
        Some(_) => {
            return Err((
                ERR_INVALID_PARAMS,
                "Invalid params: 'arguments' must be an object".to_string(),
            ));
        }
    };

    match name {
        "keenrule_check" => tool_keenrule_check(args),
        "keenrule_languages" => tool_keenrule_languages(args),
        "keenrule_review_prompt" => tool_keenrule_review_prompt(args),
        _ => Err((ERR_INVALID_PARAMS, format!("Unknown tool: {name}"))),
    }
}

struct ParsedCheckArgs {
    opts: CheckOptions,
    plugins_skipped_for_mcp: bool,
}

fn parse_check_args(args: &Map<String, Value>) -> Result<ParsedCheckArgs, (i64, String)> {
    let path_str = opt_string(args, "path")?.unwrap_or_else(|| ".".to_string());
    let base_ref = opt_string(args, "base")?.unwrap_or_else(|| "HEAD".to_string());
    let all = opt_bool(args, "all")?.unwrap_or(false);
    let staged = opt_bool(args, "staged")?.unwrap_or(false);
    let only = opt_string_vec(args, "only")?;
    let mut skip = opt_string_vec(args, "skip")?.unwrap_or_default();

    // Never execute untrusted repo [[plugins]] automatically over MCP unless explicitly trusted.
    let plugins_skipped_for_mcp =
        std::env::var("KEENRULE_TRUST_PLUGINS").ok().as_deref() != Some("1");
    if plugins_skipped_for_mcp && !skip.iter().any(|s| s.eq_ignore_ascii_case("plugins")) {
        skip.push("plugins".to_string());
    }

    let opts = CheckOptions {
        root: PathBuf::from(&path_str),
        base_ref,
        staged,
        all,
        only,
        skip,
        no_cache: false,
        coverage_file: None,
        min_coverage: 80.0,
    };

    Ok(ParsedCheckArgs {
        opts,
        plugins_skipped_for_mcp,
    })
}

fn resolve_target_root(target: &Path) -> Result<PathBuf, Value> {
    if !target.exists() {
        return Err(tool_error(format!("Path does not exist: {}", target.display())));
    }
    Ok(fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf()))
}

fn tool_keenrule_check(args: &Map<String, Value>) -> Result<Value, (i64, String)> {
    let mut parsed = parse_check_args(args)?;
    parsed.opts.root = match resolve_target_root(&parsed.opts.root) {
        Ok(root) => root,
        Err(err_val) => return Ok(err_val),
    };

    let outcome = match crate::run_with_policy(&parsed.opts, None, None, false) {
        Ok(o) => o,
        Err(e) => return Ok(tool_error(e)),
    };
    let report = outcome.report;

    let summary = format_check_summary(
        &report,
        outcome.suppressed_by_baseline,
        outcome.fixed_since_baseline,
        outcome.expired_waivers,
    );
    let report_json = match serde_json::to_string_pretty(&report) {
        Ok(s) => s,
        Err(e) => return Ok(tool_error(format!("failed to serialize CheckReport: {e}"))),
    };

    Ok(json!({
        "content": [
            { "type": "text", "text": summary },
            { "type": "text", "text": report_json }
        ],
        "isError": !report.passed
    }))
}

fn tool_keenrule_review_prompt(args: &Map<String, Value>) -> Result<Value, (i64, String)> {
    let mut parsed = parse_check_args(args)?;
    parsed.opts.root = match resolve_target_root(&parsed.opts.root) {
        Ok(root) => root,
        Err(err_val) => return Ok(err_val),
    };

    let (_outcome, prompt) = match crate::review::generate_review_prompt(
        &parsed.opts,
        None,
        None,
        false,
        parsed.plugins_skipped_for_mcp,
    ) {
        Ok(res) => res,
        Err(e) => return Ok(tool_error(e)),
    };

    Ok(json!({
        "content": [{ "type": "text", "text": prompt }],
        "isError": false
    }))
}

fn tool_keenrule_languages(args: &Map<String, Value>) -> Result<Value, (i64, String)> {
    let path_str = opt_string(args, "path")?.unwrap_or_else(|| ".".to_string());
    let target = PathBuf::from(&path_str);

    let (_cfg, registry) = if target.is_file() {
        let cfg = match Config::load(&target) {
            Ok(c) => c,
            Err(e) => return Ok(tool_error(e)),
        };
        let reg = match LanguageRegistry::build(&cfg) {
            Ok(r) => r,
            Err(e) => return Ok(tool_error(e)),
        };
        (cfg, reg)
    } else {
        let root = fs::canonicalize(&target).unwrap_or(target);
        match load_config_and_registry(&root) {
            Ok(v) => v,
            Err(e) => return Ok(tool_error(e)),
        }
    };

    let languages: Vec<Value> = registry
        .all()
        .iter()
        .map(|spec| {
            json!({
                "id": spec.id,
                "display_name": spec.display_name,
                "extensions": spec.extensions,
                "frameworks": spec.frameworks
            })
        })
        .collect();

    let payload = json!({
        "count": languages.len(),
        "languages": languages
    });
    let text = serde_json::to_string_pretty(&payload)
        .unwrap_or_else(|_| payload.to_string());

    Ok(json!({
        "content": [{ "type": "text", "text": text }],
        "isError": false
    }))
}

fn tool_error(msg: String) -> Value {
    json!({
        "content": [{ "type": "text", "text": format!("keenrule error: {msg}") }],
        "isError": true
    })
}

fn load_config_and_registry(root: &Path) -> Result<(Config, LanguageRegistry), String> {
    let cfg_path = {
        let local = root.join(".keenrule.toml");
        if local.exists() {
            local
        } else if let Some(gr) = git::repo_root(root) {
            gr.join(".keenrule.toml")
        } else {
            local
        }
    };
    let cfg = Config::load(&cfg_path)?;
    let registry = LanguageRegistry::build(&cfg)?;
    Ok((cfg, registry))
}

fn format_check_summary(
    report: &CheckReport,
    suppressed_by_baseline: usize,
    fixed_since_baseline: usize,
    expired_waivers: usize,
) -> String {
    let status = if report.passed { "PASS" } else { "FAIL" };
    let langs = if report.languages_detected.is_empty() {
        "none".to_string()
    } else {
        report.languages_detected.join(", ")
    };

    let mut out = format!(
        "keenrule [{status}] scanned {} files ({langs}) in {}ms — {} error(s), {} warning(s)",
        report.files_scanned,
        report.elapsed_ms,
        report.summary.errors,
        report.summary.warnings
    );

    if suppressed_by_baseline > 0 || fixed_since_baseline > 0 || expired_waivers > 0 {
        out.push_str(&format!(
            "\nPolicy/Baseline: {suppressed_by_baseline} baselined suppressed, {fixed_since_baseline} legacy issue(s) fixed since baseline, {expired_waivers} expired waiver(s)"
        ));
    }

    for (idx, f) in report.findings.iter().enumerate() {
        let sev = match f.severity {
            Severity::Error => "ERROR",
            Severity::Warning => "WARN",
        };
        let loc = match f.line {
            Some(line) => format!("{}:{line}", f.file),
            None => f.file.clone(),
        };
        let docs = f.resolved_docs_url();
        out.push_str(&format!(
            "\n{}. [{sev}] {} ({}) {loc}: {} | Fix: {} | Docs: {docs}",
            idx + 1,
            f.code,
            f.check,
            f.message,
            f.fix
        ));
    }

    out
}

fn opt_string(args: &Map<String, Value>, key: &str) -> Result<Option<String>, (i64, String)> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err((
            ERR_INVALID_PARAMS,
            format!("Invalid params: '{key}' must be a string"),
        )),
    }
}

fn opt_bool(args: &Map<String, Value>, key: &str) -> Result<Option<bool>, (i64, String)> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err((
            ERR_INVALID_PARAMS,
            format!("Invalid params: '{key}' must be a boolean"),
        )),
    }
}

fn opt_string_vec(
    args: &Map<String, Value>,
    key: &str,
) -> Result<Option<Vec<String>>, (i64, String)> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item.as_str() {
                    Some(s) => out.push(s.to_string()),
                    None => {
                        return Err((
                            ERR_INVALID_PARAMS,
                            format!("Invalid params: '{key}' must be an array of strings"),
                        ));
                    }
                }
            }
            Ok(Some(out))
        }
        Some(_) => Err((
            ERR_INVALID_PARAMS,
            format!("Invalid params: '{key}' must be an array of strings"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy;
    use std::process::Command;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "keenrule-mcp-test-{}-{}-{}",
            label,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn initialize_and_notifications_and_ping() {

        let init_req = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        let resp_str = handle_jsonrpc_line(init_req).expect("initialize should respond");
        let resp: Value = serde_json::from_str(&resp_str).expect("valid JSON");

        assert_eq!(resp["jsonrpc"], "2.0");
        assert_eq!(resp["id"], 1);
        assert_eq!(resp["result"]["protocolVersion"], "2024-11-05");
        assert!(resp["result"]["capabilities"]["tools"].is_object());
        assert_eq!(resp["result"]["serverInfo"]["name"], "keenrule");
        assert_eq!(
            resp["result"]["serverInfo"]["version"],
            env!("CARGO_PKG_VERSION")
        );

        let notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        assert!(handle_jsonrpc_line(notif).is_none());

        let ping = r#"{"jsonrpc":"2.0","id":"p1","method":"ping"}"#;
        let ping_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(ping).expect("ping should respond"))
                .expect("valid JSON");
        assert_eq!(ping_resp["id"], "p1");
        assert_eq!(ping_resp["result"], json!({}));
    }

    #[test]
    fn tools_list_exposes_read_only_tools_without_baseline_bypass() {
        let req = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
        let resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(req).expect("tools/list should respond"))
                .expect("valid JSON");

        let tools = resp["result"]["tools"]
            .as_array()
            .expect("tools should be an array");
        assert_eq!(tools.len(), 3);

        let names: Vec<&str> = tools
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(
            names,
            vec!["keenrule_check", "keenrule_languages", "keenrule_review_prompt"]
        );

        for tool in tools {
            assert_eq!(tool["inputSchema"]["type"], "object");
            assert!(tool["inputSchema"]["properties"].is_object());
        }
    }

    #[test]
    fn tools_call_keenrule_languages_returns_builtin_languages() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "keenrule_languages",
                "arguments": {}
            }
        })
        .to_string();

        let resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&req).expect("should respond"))
                .expect("valid JSON");
        assert_eq!(resp["result"]["isError"], false);

        let text = resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content");
        let parsed: Value = serde_json::from_str(text).expect("valid JSON payload");
        let langs = parsed["languages"].as_array().expect("languages array");
        assert!(langs.iter().any(|l| l["id"] == "rust"));
        assert!(langs.iter().any(|l| l["id"] == "typescript"));
        assert!(langs.iter().any(|l| l["id"] == "python"));
    }

    #[test]
    fn tools_call_keenrule_check_and_baseline_on_temp_dir() {
        let dir = make_temp_dir("check");
        fs::write(
            dir.join("test_sample.py"),
            "def test_missing_assertion():\n    x = 1 + 1\n",
        )
        .expect("write test file");

        // Initial check should fail with KEEN004 (missing assertion).
        let check_req = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "keenrule_check",
                "arguments": {
                    "path": dir.to_string_lossy(),
                    "all": true
                }
            }
        })
        .to_string();

        let resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&check_req).expect("should respond"))
                .expect("valid JSON");
        assert_eq!(resp["result"]["isError"], true);

        let content = resp["result"]["content"].as_array().expect("content array");
        assert_eq!(content.len(), 2);
        let summary_text = content[0]["text"].as_str().unwrap();
        assert!(summary_text.contains("keenrule [FAIL]"));
        assert!(summary_text.contains(
            "| Docs: https://michaelbrewer.github.io/keenrule/rules/#keen004-and-keen005-require-assertions"
        ));

        let report: CheckReport =
            serde_json::from_str(content[1]["text"].as_str().unwrap()).expect("valid CheckReport");
        assert!(!report.passed);
        assert!(report.findings.iter().any(|f| {
            f.code == "KEEN004"
                && f.docs_url.as_deref()
                    == Some("https://michaelbrewer.github.io/keenrule/rules/#keen004-and-keen005-require-assertions")
        }));

        // Agents must not be able to baseline away failures via MCP.
        let baseline_req = json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "keenrule_baseline",
                "arguments": {
                    "path": dir.to_string_lossy()
                }
            }
        })
        .to_string();

        let base_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&baseline_req).expect("should respond"))
                .expect("valid JSON");
        assert_eq!(base_resp["error"]["code"], ERR_INVALID_PARAMS);
        assert!(!dir.join(".keenrule-baseline.json").exists());

        // Human-created baseline file is still honored by keenrule_check.
        policy::save_baseline(&dir.join(".keenrule-baseline.json"), &report).unwrap();

        let recheck_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&check_req).expect("should respond"))
                .expect("valid JSON");
        assert_eq!(recheck_resp["result"]["isError"], false);
        let recheck_report: CheckReport =
            serde_json::from_str(recheck_resp["result"]["content"][1]["text"].as_str().unwrap())
                .expect("valid CheckReport");
        assert!(recheck_report.passed);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tools_call_keenrule_review_prompt_returns_non_error_prompt_with_findings_and_blind_spots() {
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let dir = make_temp_dir("review-prompt");
        let _guard = Cleanup(dir.clone());

        let run_git = |args: &[&str]| {
            let out = Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(args)
                .output()
                .expect("git must be installed");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };

        run_git(&["init", "-q", "-b", "main"]);
        run_git(&["config", "user.email", "test@keenrule.dev"]);
        run_git(&["config", "user.name", "Keenrule Test"]);
        fs::write(dir.join("README.md"), "# demo\n").expect("write readme");
        run_git(&["add", "-A"]);
        run_git(&["commit", "-q", "-m", "init"]);

        // Add an untested/assertion-less test file to trigger KEEN004 in the working-tree diff.
        fs::write(
            dir.join("test_sample.py"),
            "def test_missing_assertion():\n    x = 1 + 1\n",
        )
        .expect("write test file");

        let req = json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "keenrule_review_prompt",
                "arguments": {
                    "path": dir.to_string_lossy()
                }
            }
        })
        .to_string();

        let resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&req).expect("should respond"))
                .expect("valid JSON");
        assert_eq!(resp["result"]["isError"], false);

        let content = resp["result"]["content"].as_array().expect("content array");
        assert_eq!(content.len(), 1);
        let prompt = content[0]["text"].as_str().expect("prompt text");

        assert!(prompt.contains("## Diff Summary"));
        assert!(prompt.contains("`A` `test_sample.py` (+2/-0, python)"));
        assert!(prompt.contains("## Keenrule Findings & Agent Fix Prompts"));
        assert!(prompt.contains("KEEN004"));
        assert!(prompt.contains("**Fix prompt:**"));
        assert!(prompt.contains(
            "- Rule docs: https://michaelbrewer.github.io/keenrule/rules/#keen004-and-keen005-require-assertions"
        ));
        assert!(prompt.contains("## Areas Static Checks Could Not Judge"));
        assert!(prompt.contains("KEENRULE_TRUST_PLUGINS=1"));

        // Non-existent path returns a tool error.
        let missing_req = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "keenrule_review_prompt",
                "arguments": {
                    "path": dir.join("does-not-exist").to_string_lossy()
                }
            }
        })
        .to_string();
        let missing_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&missing_req).expect("should respond"))
                .expect("valid JSON");
        assert_eq!(missing_resp["result"]["isError"], true);
    }

    #[test]
    fn errors_for_invalid_json_unknown_method_and_invalid_params() {
        let parse_err: Value = serde_json::from_str(
            &handle_jsonrpc_line("{not valid json").expect("should respond"),
        )
        .expect("valid JSON");
        assert_eq!(parse_err["error"]["code"], ERR_PARSE);

        let unknown_method: Value = serde_json::from_str(
            &handle_jsonrpc_line(r#"{"jsonrpc":"2.0","id":9,"method":"does/not/exist"}"#)
                .expect("should respond"),
        )
        .expect("valid JSON");
        assert_eq!(unknown_method["id"], 9);
        assert_eq!(unknown_method["error"]["code"], ERR_METHOD_NOT_FOUND);

        let unknown_tool: Value = serde_json::from_str(
            &handle_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"nope"}}"#,
            )
            .expect("should respond"),
        )
        .expect("valid JSON");
        assert_eq!(unknown_tool["id"], 10);
        assert_eq!(unknown_tool["error"]["code"], ERR_INVALID_PARAMS);

        let bad_arg_type: Value = serde_json::from_str(
            &handle_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"keenrule_check","arguments":{"all":"yes"}}}"#,
            )
            .expect("should respond"),
        )
        .expect("valid JSON");
        assert_eq!(bad_arg_type["id"], 11);
        assert_eq!(bad_arg_type["error"]["code"], ERR_INVALID_PARAMS);
    }
}
