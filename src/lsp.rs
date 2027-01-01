use crate::cache::{self, ScanCache};
use crate::checks::CheckOptions;
use crate::config;
use crate::lang::LanguageRegistry;
use crate::policy;
use crate::report::{CheckReport, Finding, ReportSummary, Severity};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
const DIAG_END_CHARACTER: u64 = 120;

/// Run Keenrule's LSP server over stdin/stdout using `Content-Length` framing until EOF or `exit`.
pub fn run_lsp_server() -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut writer = io::BufWriter::new(stdout.lock());
    let mut server = LspServer::new();

    while let Some(msg) = read_lsp_message(&mut reader)? {
        for outgoing in server.handle_message(&msg) {
            if let Err(e) = write_lsp_frame(&mut writer, &outgoing) {
                if e.kind() == io::ErrorKind::BrokenPipe {
                    return Ok(());
                }
                return Err(format!("failed to write LSP message: {e}"));
            }
        }
        if server.is_exit_requested() {
            break;
        }
    }

    Ok(())
}

/// Read a single LSP JSON-RPC message framed with `Content-Length` headers.
/// Returns `Ok(None)` on clean EOF before the next message starts.
pub fn read_lsp_message<R: BufRead>(reader: &mut R) -> Result<Option<Value>, String> {
    let mut line = String::new();
    let mut content_length: Option<usize> = None;
    let mut saw_header = false;

    loop {
        line.clear();
        let bytes = reader
            .read_line(&mut line)
            .map_err(|e| format!("failed to read LSP header: {e}"))?;
        if bytes == 0 {
            if !saw_header {
                return Ok(None);
            }
            return Err("unexpected EOF while reading LSP headers".to_string());
        }

        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        saw_header = true;

        let Some((name, value)) = trimmed.split_once(':') else {
            return Err(format!("malformed LSP header line: {trimmed}"));
        };
        if name.eq_ignore_ascii_case("content-length") {
            let parsed = value
                .trim()
                .parse::<usize>()
                .map_err(|e| format!("invalid Content-Length '{value}': {e}"))?;
            content_length = Some(parsed);
        }
    }

    let len = content_length.ok_or_else(|| "missing Content-Length header".to_string())?;
    let mut body = vec![0u8; len];
    reader
        .read_exact(&mut body)
        .map_err(|e| format!("failed to read LSP body ({len} bytes): {e}"))?;
    let msg =
        serde_json::from_slice(&body).map_err(|e| format!("invalid LSP JSON payload: {e}"))?;
    Ok(Some(msg))
}

/// Write a single LSP JSON-RPC message framed with `Content-Length: <N>\r\n\r\n<body>`.
pub fn write_lsp_message<W: Write>(writer: &mut W, msg: &Value) -> Result<(), String> {
    write_lsp_frame(writer, msg).map_err(|e| format!("failed to write LSP message: {e}"))
}

fn write_lsp_frame<W: Write>(writer: &mut W, msg: &Value) -> io::Result<()> {
    let body = serde_json::to_vec(msg).map_err(io::Error::other)?;
    write!(writer, "Content-Length: {}\r\n\r\n", body.len())?;
    writer.write_all(&body)?;
    writer.flush()
}

/// Convert a `file://` URI (including percent-encoded bytes and Windows `file:///C:/...`) to a path.
pub fn uri_to_path(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    let path_part = rest.strip_prefix("localhost").unwrap_or(rest);
    if !path_part.starts_with('/') {
        return None;
    }

    let decoded = percent_decode(path_part)?;
    let bytes = decoded.as_bytes();
    let normalized = if bytes.len() >= 3
        && bytes[0] == b'/'
        && bytes[1].is_ascii_alphabetic()
        && bytes[2] == b':'
    {
        &decoded[1..]
    } else {
        decoded.as_str()
    };
    Some(PathBuf::from(normalized))
}

/// Convert a filesystem path to a `file://` URI, percent-encoding spaces and reserved bytes.
pub fn path_to_uri(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let mut out = String::with_capacity(raw.len() + 8);
    out.push_str("file://");
    if !raw.starts_with('/') {
        out.push('/');
    }
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/' | b':') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX_UPPER[(b >> 4) as usize] as char);
            out.push(HEX_UPPER[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = hex_value(*bytes.get(i + 1)?)?;
            let lo = hex_value(*bytes.get(i + 2)?)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

struct CachedContext {
    cfg: config::Config,
    current_cfg: config::Config,
    registry: LanguageRegistry,
    baseline: Option<policy::BaselineFile>,
    base_baseline: Option<policy::BaselineFile>,
    base_policy: Option<policy::PolicyConfig>,
    supabase_ctx: Option<crate::exposure::SupabaseContext>,
}

impl fmt::Debug for CachedContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedContext")
            .field("cfg", &self.cfg)
            .field("has_baseline", &self.baseline.is_some())
            .finish()
    }
}

/// Stateful LSP JSON-RPC handler kept pure of stdio so tests can drive it directly.
#[derive(Debug, Default)]
pub struct LspServer {
    root: Option<PathBuf>,
    shutdown_requested: bool,
    exit_requested: bool,
    published_diagnostics: BTreeMap<String, Vec<Value>>,
    single_file_findings: BTreeMap<PathBuf, Vec<Finding>>,
    open_buffers: BTreeMap<PathBuf, String>,
    cached_ctx: Option<CachedContext>,
}

impl LspServer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_exit_requested(&self) -> bool {
        self.exit_requested
    }

    /// Process a single incoming JSON-RPC message and return zero or more outgoing messages.
    pub fn handle_message(&mut self, msg: &Value) -> Vec<Value> {
        let Some(obj) = msg.as_object() else {
            return vec![error_response(
                Value::Null,
                ERR_INVALID_REQUEST,
                "Invalid Request: expected JSON object".to_string(),
            )];
        };

        let id = obj.get("id").cloned();
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return match id {
                Some(id) => vec![error_response(
                    id,
                    ERR_INVALID_REQUEST,
                    "Invalid Request: missing string 'method'".to_string(),
                )],
                None => vec![],
            };
        };

        let params = obj.get("params");
        match method {
            "initialize" => {
                self.root = extract_root(params);
                self.cached_ctx = None;
                let Some(id) = id else {
                    return vec![];
                };
                vec![ok_response(
                    id,
                    json!({
                        "capabilities": {
                            "textDocumentSync": {
                                "openClose": true,
                                "change": 1,
                                "save": { "includeText": false }
                            },
                            "codeActionProvider": true
                        },
                        "serverInfo": {
                            "name": "keenrule",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    }),
                )]
            }
            "initialized" => {
                if self.shutdown_requested {
                    return vec![];
                }
                let Some(root) = self.root.clone() else {
                    return vec![];
                };
                self.scan_and_publish(&root, None)
            }
            "textDocument/didOpen" => {
                if self.shutdown_requested {
                    return vec![];
                }
                let active_path = extract_doc_uri(params).and_then(uri_to_path);
                if let Some(ref path) = active_path
                    && let Some(text) = params
                        .and_then(|p| p.pointer("/textDocument/text"))
                        .and_then(Value::as_str)
                {
                    self.open_buffers.insert(path.clone(), text.to_string());
                }
                let Some(root) = self.root.clone() else {
                    return vec![];
                };
                self.scan_and_publish(&root, active_path.as_deref())
            }
            "textDocument/didChange" => {
                if self.shutdown_requested {
                    return vec![];
                }
                let Some(doc_path) = extract_doc_uri(params).and_then(uri_to_path) else {
                    return vec![];
                };
                let Some(text) = params
                    .and_then(|p| p.get("contentChanges"))
                    .and_then(Value::as_array)
                    .and_then(|changes| changes.last())
                    .and_then(|c| c.get("text"))
                    .and_then(Value::as_str)
                else {
                    return vec![];
                };
                self.open_buffers.insert(doc_path.clone(), text.to_string());
                let Some(root) = self.root.clone() else {
                    return vec![];
                };
                self.scan_single_buffer_and_publish(&root, &doc_path, text)
            }
            "textDocument/didSave" => {
                if self.shutdown_requested {
                    return vec![];
                }
                let active_path = extract_doc_uri(params).and_then(uri_to_path);
                if let Some(ref path) = active_path {
                    if let Some(text) = params.and_then(|p| p.get("text")).and_then(Value::as_str) {
                        self.open_buffers.insert(path.clone(), text.to_string());
                    } else {
                        self.open_buffers.remove(path);
                    }
                }
                let Some(root) = self.root.clone() else {
                    return vec![];
                };
                self.scan_and_publish(&root, active_path.as_deref())
            }
            "textDocument/didClose" => {
                if self.shutdown_requested {
                    return vec![];
                }
                let Some(path) = extract_doc_uri(params).and_then(uri_to_path) else {
                    return vec![];
                };
                self.open_buffers.remove(&path);
                if self.single_file_findings.remove(&path).is_none() {
                    return vec![];
                }
                let Some(root) = self.root.clone() else {
                    return vec![];
                };
                self.scan_and_publish(&root, None)
            }
            "textDocument/codeAction" => {
                let Some(id) = id else {
                    return vec![];
                };
                let actions = self.code_actions(params);
                vec![ok_response(id, Value::Array(actions))]
            }
            "shutdown" => {
                self.shutdown_requested = true;
                match id {
                    Some(id) => vec![ok_response(id, Value::Null)],
                    None => vec![],
                }
            }
            "exit" => {
                self.exit_requested = true;
                vec![]
            }
            _ => match id {
                Some(id) => vec![error_response(
                    id,
                    ERR_METHOD_NOT_FOUND,
                    format!("Method not found: {method}"),
                )],
                None => vec![],
            },
        }
    }

    /// Group findings by URI, emit `publishDiagnostics` notifications, and clear stale URIs.
    pub fn publish_findings(&mut self, root: &Path, findings: &[Finding]) -> Vec<Value> {
        let mut grouped: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        for finding in findings {
            let uri = path_to_uri(&root.join(&finding.file));
            grouped
                .entry(uri)
                .or_default()
                .push(finding_to_diagnostic(finding));
        }

        let mut notifications = Vec::new();

        for (uri, diags) in &grouped {
            notifications.push(publish_diagnostics_notification(uri, diags));
        }

        let stale_uris: Vec<String> = self
            .published_diagnostics
            .keys()
            .filter(|uri| !grouped.contains_key(*uri))
            .cloned()
            .collect();
        for uri in stale_uris {
            notifications.push(publish_diagnostics_notification(&uri, &[]));
        }

        self.published_diagnostics = grouped;
        notifications
    }

    fn scan_and_publish(&mut self, root: &Path, active_path: Option<&Path>) -> Vec<Value> {
        let skip = if std::env::var("KEENRULE_TRUST_PLUGINS").ok().as_deref() == Some("1") {
            vec![]
        } else {
            // Never execute untrusted workspace [[plugins]] automatically on IDE open.
            vec!["plugins".to_string()]
        };
        let opts = CheckOptions {
            root: root.to_path_buf(),
            base_ref: "HEAD".to_string(),
            staged: false,
            all: false,
            only: None,
            skip,
            no_cache: false,
            coverage_file: None,
            min_coverage: 80.0,
        };
        let outcome = (|| -> Result<policy::PolicyOutcome, String> {
            let mut ctx = load_context(root)?;
            let mut report = crate::checks::run_checks(&opts, &ctx.current_cfg, &ctx.registry)?;

            if let Some(doc_path) = active_path {
                let content_override = self.open_buffers.get(doc_path).map(String::as_str);
                if let Some(override_text) = content_override
                    && let Some(rel_path) = rel_path_in_root(root, doc_path)
                    && fs::read_to_string(doc_path).ok().as_deref() != Some(override_text)
                {
                    report.findings.retain(|f| {
                        !(f.file == rel_path
                            && matches!(
                                f.code.as_str(),
                                "KEEN004" | "KEEN005" | "KEEN007" | "KEEN008" | "KEEN011"
                            ))
                    });
                }
                let mut file_findings = scan_single_file(
                    root,
                    &ctx.cfg,
                    &ctx.registry,
                    doc_path,
                    content_override,
                    &mut ctx.supabase_ctx,
                );
                file_findings.extend(cached_dead_code_findings(
                    root,
                    &ctx.cfg,
                    &ctx.registry,
                    doc_path,
                    content_override,
                ));
                if file_findings.is_empty() {
                    self.single_file_findings.remove(doc_path);
                } else {
                    self.single_file_findings
                        .insert(doc_path.to_path_buf(), file_findings);
                }
            }

            // Merge single-file diagnostics from open/saved docs after diff findings so
            // richer diff-mode messages win during deduplication.
            for findings in self.single_file_findings.values() {
                report.findings.extend(findings.iter().cloned());
            }
            report.findings = dedup_findings(report.findings);

            let today = policy::current_date_ymd();
            let changes = crate::tamper::list_changes(root, "HEAD", false).unwrap_or_default();
            let changed = crate::tamper::changed_file_set(&changes);
            let baseline = if ctx.base_policy.is_some() {
                crate::tamper::enforcement_baseline(
                    ctx.base_baseline.as_ref(),
                    ctx.baseline.as_ref(),
                    &changed,
                    &report.findings,
                )
            } else {
                ctx.baseline.clone()
            };
            let mut outcome = policy::apply_policy(
                report,
                &ctx.cfg.policy,
                baseline.as_ref(),
                &today,
            );
            if let Some(ref base_policy) = ctx.base_policy {
                crate::tamper::apply_keen010_level(&mut outcome.report.findings, base_policy);
                outcome.report = outcome.report.finalize();
            }
            self.cached_ctx = Some(ctx);
            Ok(outcome)
        })();

        match outcome {
            Ok(outcome) => self.publish_findings(root, &outcome.report.findings),
            Err(err) => vec![log_message_notification(
                1,
                format!("keenrule check failed: {err}"),
            )],
        }
    }

    fn scan_single_buffer_and_publish(
        &mut self,
        root: &Path,
        doc_path: &Path,
        text: &str,
    ) -> Vec<Value> {
        if self.cached_ctx.is_none() {
            match load_context(root) {
                Ok(ctx) => self.cached_ctx = Some(ctx),
                Err(err) => {
                    return vec![log_message_notification(
                        1,
                        format!("keenrule check failed: {err}"),
                    )];
                }
            }
        }
        let ctx = self.cached_ctx.as_mut().expect("cached_ctx initialized");
        let raw_findings = dedup_findings(scan_single_file(
            root,
            &ctx.cfg,
            &ctx.registry,
            doc_path,
            Some(text),
            &mut ctx.supabase_ctx,
        ));
        let today = policy::current_date_ymd();
        let outcome = policy::apply_policy(
            single_file_report(root, raw_findings),
            &ctx.cfg.policy,
            ctx.baseline.as_ref(),
            &today,
        );
        let findings = outcome.report.findings;

        if findings.is_empty() {
            self.single_file_findings.remove(doc_path);
        } else {
            self.single_file_findings
                .insert(doc_path.to_path_buf(), findings.clone());
        }

        let uri = path_to_uri(doc_path);
        if findings.is_empty() {
            if self.published_diagnostics.remove(&uri).is_some() {
                vec![publish_diagnostics_notification(&uri, &[])]
            } else {
                vec![]
            }
        } else {
            let diags: Vec<Value> = findings.iter().map(finding_to_diagnostic).collect();
            self.published_diagnostics.insert(uri.clone(), diags.clone());
            vec![publish_diagnostics_notification(&uri, &diags)]
        }
    }

    fn code_actions(&self, params: Option<&Value>) -> Vec<Value> {
        let Some(params) = params else {
            return vec![];
        };
        let Some(uri) = extract_doc_uri(Some(params)) else {
            return vec![];
        };
        let Some(req_range) = params.get("range").and_then(parse_range) else {
            return vec![];
        };

        let cached = self.published_diagnostics.get(uri).map(Vec::as_slice);
        let fallback = params
            .pointer("/context/diagnostics")
            .and_then(Value::as_array)
            .map(Vec::as_slice);
        let diagnostics = cached.or(fallback).unwrap_or(&[]);

        let source = uri_to_path(uri).and_then(|path| {
            self.open_buffers
                .get(&path)
                .cloned()
                .or_else(|| fs::read_to_string(path).ok())
        });
        let Some(source) = source else {
            return vec![];
        };

        diagnostics
            .iter()
            .filter(|diag| diag.get("source").and_then(Value::as_str) == Some("keenrule"))
            .filter(|diag| {
                diag.get("range")
                    .and_then(parse_range)
                    .is_some_and(|r| ranges_overlap(r, req_range))
            })
            .filter_map(|diag| diagnostic_to_code_action(uri, &source, diag))
            .collect()
    }
}

fn extract_doc_uri(params: Option<&Value>) -> Option<&str> {
    params?.pointer("/textDocument/uri")?.as_str()
}

fn rel_path_in_root(root: &Path, path: &Path) -> Option<String> {
    let rel = if let Ok(r) = path.strip_prefix(root) {
        r.to_path_buf()
    } else {
        let canon_root = root.canonicalize().ok()?;
        let canon_path = path.canonicalize().ok()?;
        canon_path.strip_prefix(&canon_root).ok()?.to_path_buf()
    };
    let s = rel.to_string_lossy().replace('\\', "/");
    (!s.is_empty()).then_some(s)
}

fn is_user_ignored_rel(rel_path: &str, user_ignores: &[String]) -> bool {
    let rel = rel_path.trim_start_matches("./");
    user_ignores.iter().any(|raw| {
        let pat = raw.trim().replace('\\', "/");
        let pat = pat.trim_start_matches("./");
        if pat.is_empty() {
            return false;
        }
        if policy::path_matches_glob(pat, rel) {
            return true;
        }
        let clean = pat.trim_end_matches('/');
        !clean.contains('/')
            && rel
                .split('/')
                .any(|seg| policy::path_matches_glob(clean, seg))
    })
}

fn is_ignored_rel(rel_path: &str, user_ignores: &[String]) -> bool {
    let rel = rel_path.trim_start_matches("./");
    if rel
        .split('/')
        .any(|seg| config::default_ignore_dirs().contains(&seg))
    {
        return true;
    }
    is_user_ignored_rel(rel, user_ignores)
}

fn load_context(root: &Path) -> Result<CachedContext, String> {
    let current_cfg = crate::tamper::load_current_config(root, None, false)?;
    let snapshot = crate::tamper::load_base_snapshot(root, "HEAD", false, &current_cfg);
    let cfg = snapshot
        .as_ref()
        .map(|snap| crate::tamper::enforcement_config(&snap.config, &current_cfg))
        .unwrap_or_else(|| current_cfg.clone());
    let registry = LanguageRegistry::build(&cfg)?;
    let bp = crate::resolve_baseline_path(root, &cfg, None);
    let baseline = policy::load_baseline(&bp)?;
    Ok(CachedContext {
        cfg,
        current_cfg,
        registry,
        baseline,
        base_baseline: snapshot.as_ref().and_then(|s| s.baseline.clone()),
        base_policy: snapshot.map(|s| s.config.policy),
        supabase_ctx: None,
    })
}

fn single_file_report(root: &Path, findings: Vec<Finding>) -> CheckReport {
    let repo_name = root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "repo".to_string());
    CheckReport {
        schema_version: "1.0".to_string(),
        tool: "keenrule".to_string(),
        repo_name,
        base_ref: None,
        passed: true,
        elapsed_ms: 0,
        files_scanned: 1,
        bytes_scanned: 0,
        tokens_saved_estimate: 0,
        languages_detected: Vec::new(),
        checks_run: Vec::new(),
        summary: ReportSummary::default(),
        findings,
    }
}

fn scan_single_file(
    root: &Path,
    cfg: &config::Config,
    registry: &LanguageRegistry,
    doc_path: &Path,
    content_override: Option<&str>,
    supabase_ctx: &mut Option<crate::exposure::SupabaseContext>,
) -> Vec<Finding> {
    let Some(rel_path) = rel_path_in_root(root, doc_path) else {
        return Vec::new();
    };
    let is_agent_secret = crate::secrets::is_agent_secret_path(&rel_path);
    if is_user_ignored_rel(&rel_path, &cfg.ignore)
        || (!is_agent_secret && is_ignored_rel(&rel_path, &[]))
    {
        return Vec::new();
    }
    let owned_content;
    let content = match content_override {
        Some(text) => text,
        None => {
            if !doc_path.is_file() {
                return Vec::new();
            }
            let Ok(disk) = fs::read_to_string(doc_path) else {
                return Vec::new();
            };
            owned_content = disk;
            owned_content.as_str()
        }
    };

    let lang = registry.for_path(Path::new(&rel_path));
    let mut findings = Vec::new();

    if cfg.checks.no_secrets {
        findings.extend(crate::secrets::scan_secrets(
            &rel_path,
            content,
            lang.map(|l| l.id.as_str()),
        ));
    }

    if cfg.checks.ci_supply_chain && crate::ci_sec::is_ci_or_container_path(&rel_path) {
        findings.extend(crate::ci_sec::scan_ci_and_containers(&rel_path, content));
    }

    if cfg.checks.backend_exposure && crate::exposure::is_exposure_scan_path(&rel_path) {
        // Only detect Supabase workspace metadata for SQL migrations; avoid disk walks on non-SQL keystrokes.
        let (supabase_repo, exposed_schemas): (bool, &[String]) =
            if crate::exposure::is_sql_path(&rel_path) {
                let sb = supabase_ctx
                    .get_or_insert_with(|| crate::exposure::detect_supabase_context(root));
                (sb.is_supabase, sb.exposed_schemas.as_slice())
            } else {
                (false, &[])
            };
        findings.extend(crate::exposure::scan_exposure_with_schemas(
            &rel_path,
            content,
            supabase_repo,
            exposed_schemas,
        ));
    }

    if cfg.checks.require_assertions
        && let Some(lang) = lang
        && (lang.is_test_file(&rel_path) || lang.inline_tests)
    {
        for test in crate::parse::extract_tests(content, lang) {
            if test.skipped {
                continue;
            }
            if !test.has_assertion {
                findings.push(Finding {
                    code: "KEEN004".to_string(),
                    check: "require-assertions".to_string(),
                    severity: Severity::Error,
                    language: Some(lang.id.clone()),
                    file: rel_path.clone(),
                    line: Some(test.line),
                    symbol: Some(test.name.clone()),
                    message: format!(
                        "Test '{}' at {}:{} has no assertions.",
                        test.name, rel_path, test.line
                    ),
                    fix: format!(
                        "Add real assertions to test '{}' at {}:{} verifying expected return values, state, or errors.",
                        test.name, rel_path, test.line
                    ),
                });
            } else if test.tautological_only {
                findings.push(Finding {
                    code: "KEEN005".to_string(),
                    check: "require-assertions".to_string(),
                    severity: Severity::Error,
                    language: Some(lang.id.clone()),
                    file: rel_path.clone(),
                    line: Some(test.line),
                    symbol: Some(test.name.clone()),
                    message: format!(
                        "Test '{}' at {}:{} only contains tautological assertions.",
                        test.name, rel_path, test.line
                    ),
                    fix: format!(
                        "Replace tautological assertions in test '{}' at {}:{} with assertions on real behavior or return values.",
                        test.name, rel_path, test.line
                    ),
                });
            }
        }
    }

    findings
}

fn cached_dead_code_findings(
    root: &Path,
    cfg: &config::Config,
    registry: &LanguageRegistry,
    doc_path: &Path,
    content_override: Option<&str>,
) -> Vec<Finding> {
    if !cfg.checks.dead_code {
        return Vec::new();
    }
    let Some(rel_path) = rel_path_in_root(root, doc_path) else {
        return Vec::new();
    };
    if is_ignored_rel(&rel_path, &cfg.ignore) {
        return Vec::new();
    }
    let Some(lang) = registry.for_path(Path::new(&rel_path)) else {
        return Vec::new();
    };
    if lang.is_test_file(&rel_path) {
        return Vec::new();
    }

    let cpath = cache::cache_path(root);
    if !cpath.is_file() {
        return Vec::new();
    }
    let cfg_sig = serde_json::to_string(cfg).unwrap_or_default();
    let fp = cache::config_fingerprint(&cfg_sig);
    let sc = ScanCache::load(&cpath, fp);
    let Some(entry) = sc.files.get(&rel_path) else {
        return Vec::new();
    };
    if entry.is_generated || entry.decls.is_empty() {
        return Vec::new();
    }
    // Skip stale cached KEEN006 when an open buffer diverges from the cached file contents.
    if let Some(text) = content_override
        && cache::fnv1a_64(text.as_bytes()) != entry.content_hash
    {
        return Vec::new();
    }

    let mut ident_counts: HashMap<&str, usize> = HashMap::new();
    let mut decl_counts: HashMap<&str, usize> = HashMap::new();
    for cached in sc.files.values() {
        for (ident, &count) in &cached.ident_counts {
            *ident_counts.entry(ident.as_str()).or_insert(0) += count;
        }
        if !cached.is_generated {
            for decl in &cached.decls {
                *decl_counts.entry(decl.name.as_str()).or_insert(0) += 1;
            }
        }
    }

    entry
        .decls
        .iter()
        .filter(|sym| !sym.is_entrypoint && !sym.is_test && !sym.is_ignored)
        .filter(|sym| {
            let total = ident_counts.get(sym.name.as_str()).copied().unwrap_or(0);
            let decls = decl_counts.get(sym.name.as_str()).copied().unwrap_or(1);
            total <= decls
        })
        .map(|sym| Finding {
            code: "KEEN006".to_string(),
            check: "dead-code".to_string(),
            severity: Severity::Error,
            language: Some(lang.id.clone()),
            file: rel_path.clone(),
            line: Some(sym.line),
            symbol: Some(sym.name.clone()),
            message: format!(
                "Symbol '{}' at {}:{} appears to be dead code (0 references found).",
                sym.name, rel_path, sym.line
            ),
            fix: format!(
                "Symbol '{}' has 0 references anywhere in the repo. Wire it up in production code, delete it if unused, or if invoked dynamically by a framework, add its annotation/name to `.keenrule.toml` or mark it with `keenrule:ignore`.",
                sym.name
            ),
        })
        .collect()
}

fn dedup_findings(findings: Vec<Finding>) -> Vec<Finding> {
    let mut seen = HashSet::with_capacity(findings.len());
    findings
        .into_iter()
        .filter(|f| seen.insert((f.file.clone(), f.line, f.code.clone(), f.symbol.clone())))
        .collect()
}

fn extract_root(params: Option<&Value>) -> Option<PathBuf> {
    let params = params?;
    if let Some(root_uri) = params.get("rootUri").and_then(Value::as_str)
        && let Some(path) = uri_to_path(root_uri)
    {
        return Some(path);
    }
    if let Some(root_path) = params.get("rootPath").and_then(Value::as_str)
        && !root_path.is_empty()
    {
        return Some(PathBuf::from(root_path));
    }
    params
        .pointer("/workspaceFolders/0/uri")
        .and_then(Value::as_str)
        .and_then(uri_to_path)
}

fn finding_to_diagnostic(finding: &Finding) -> Value {
    let line = finding.line.unwrap_or(1).saturating_sub(1) as u64;
    let severity = match finding.severity {
        Severity::Error => 1,
        Severity::Warning => 2,
    };
    json!({
        "range": {
            "start": { "line": line, "character": 0 },
            "end": { "line": line, "character": DIAG_END_CHARACTER }
        },
        "severity": severity,
        "code": finding.code,
        "source": "keenrule",
        "message": format!("{}\nFix: {}", finding.message, finding.fix),
        "data": {
            "check": finding.check,
            "code": finding.code,
            "symbol": finding.symbol,
            "fix": finding.fix
        }
    })
}

fn keenrule_ignore_comment(uri: &str) -> Option<&'static str> {
    let path = uri_to_path(uri)?;
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "py" | "pyi" | "rb" | "rake" | "sh" | "bash" | "zsh" | "bats" | "tf" | "hcl" | "yml"
        | "yaml" | "toml" => Some("# keenrule:ignore"),
        "sql" => Some("-- keenrule:ignore"),
        "rs" | "ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs" | "java" | "kt"
        | "kts" | "cs" | "go" | "php" | "c" | "cc" | "cpp" | "cxx" | "h" | "hpp" | "hh"
        | "swift" => Some("// keenrule:ignore"),
        _ => None,
    }
}

fn replace_yaml_bool_true(line: &str, key: &str) -> Option<(u64, u64, &'static str)> {
    let trimmed_start_len = line.len() - line.trim_start().len();
    let mut rest = &line[trimmed_start_len..];
    let mut offset = trimmed_start_len;
    if let Some(after_dash) = rest.strip_prefix('-')
        && after_dash.starts_with([' ', '\t'])
    {
        let ws = after_dash.len() - after_dash.trim_start().len();
        offset += 1 + ws;
        rest = &after_dash[ws..];
    }
    let colon_pos = rest.find(':')?;
    if !rest[..colon_pos].trim_end().eq_ignore_ascii_case(key) {
        return None;
    }
    let after_colon = &rest[colon_pos + 1..];
    let ws = after_colon.len() - after_colon.trim_start().len();
    let val_offset = offset + colon_pos + 1 + ws;
    let val = &after_colon[ws..];
    let first_byte = val.as_bytes().first().copied();
    let (quote_len, unquoted) = if matches!(first_byte, Some(b'"' | b'\'')) {
        (1, &val[1..])
    } else {
        (0, val)
    };
    if !unquoted
        .get(..4)
        .is_some_and(|p| p.eq_ignore_ascii_case("true"))
    {
        return None;
    }
    let after_true = &unquoted[4..];
    let valid_boundary = if quote_len == 1 {
        after_true.as_bytes().first().copied() == first_byte
    } else {
        after_true.is_empty() || after_true.starts_with([' ', '\t', '#'])
    };
    if !valid_boundary {
        return None;
    }
    let start_byte = val_offset + quote_len;
    let end_byte = start_byte + 4;
    let start_col = line[..start_byte].encode_utf16().count() as u64;
    let end_col = line[..end_byte].encode_utf16().count() as u64;
    Some((start_col, end_col, "false"))
}

fn diagnostic_to_code_action(uri: &str, source: &str, diag: &Value) -> Option<Value> {
    let code = diag
        .pointer("/data/code")
        .or_else(|| diag.get("code"))
        .and_then(Value::as_str)?;
    let line_idx = diag.pointer("/range/start/line")?.as_u64()? as usize;
    let line_text = source.lines().nth(line_idx)?;

    let (title, start_col, end_col, new_text) = match code {
        "KEEN006" => {
            if line_text.contains("keenrule:ignore") {
                return None;
            }
            let comment = keenrule_ignore_comment(uri)?;
            let end_col = line_text.encode_utf16().count() as u64;
            let insert = if line_text.is_empty() || line_text.ends_with([' ', '\t']) {
                comment.to_string()
            } else {
                format!(" {comment}")
            };
            (
                "Keenrule [KEEN006]: Mark dynamic entrypoint with keenrule:ignore".to_string(),
                end_col,
                end_col,
                insert,
            )
        }
        "KEEN008" => {
            let symbol = diag.pointer("/data/symbol").and_then(Value::as_str)?;
            if !matches!(
                symbol,
                "privileged" | "allowPrivilegeEscalation" | "continue-on-error" | "allow_failure"
            ) {
                return None;
            }
            let (start_col, end_col, replacement) = replace_yaml_bool_true(line_text, symbol)?;
            (
                format!("Keenrule [KEEN008]: Set {symbol}: false"),
                start_col,
                end_col,
                replacement.to_string(),
            )
        }
        _ => return None,
    };

    Some(json!({
        "title": title,
        "kind": "quickfix",
        "diagnostics": [diag],
        "edit": {
            "changes": {
                uri: [{
                    "range": {
                        "start": { "line": line_idx, "character": start_col },
                        "end": { "line": line_idx, "character": end_col }
                    },
                    "newText": new_text
                }]
            }
        }
    }))
}

#[derive(Debug, Clone, Copy)]
struct Position {
    line: u64,
    character: u64,
}

#[derive(Debug, Clone, Copy)]
struct Range {
    start: Position,
    end: Position,
}

fn parse_position(val: &Value) -> Option<Position> {
    Some(Position {
        line: val.get("line")?.as_u64()?,
        character: val.get("character")?.as_u64()?,
    })
}

fn parse_range(val: &Value) -> Option<Range> {
    Some(Range {
        start: parse_position(val.get("start")?)?,
        end: parse_position(val.get("end")?)?,
    })
}

fn pos_le(a: Position, b: Position) -> bool {
    (a.line, a.character) <= (b.line, b.character)
}

fn ranges_overlap(a: Range, b: Range) -> bool {
    pos_le(a.start, b.end) && pos_le(b.start, a.end)
}

fn publish_diagnostics_notification(uri: &str, diagnostics: &[Value]) -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": "textDocument/publishDiagnostics",
        "params": {
            "uri": uri,
            "diagnostics": diagnostics
        }
    })
}

fn log_message_notification(level: u64, message: String) -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": "window/logMessage",
        "params": {
            "type": level,
            "message": message
        }
    })
}

fn ok_response(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn error_response(id: Value, code: i64, message: String) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempGitRepo {
        dir: PathBuf,
    }

    impl TempGitRepo {
        fn new(name: &str) -> Self {
            let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "keenrule_lsp_test_{name}_{}_{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            git(&dir, &["init", "-q"]);
            git(&dir, &["config", "user.email", "test@keenrule.dev"]);
            git(&dir, &["config", "user.name", "Keenrule Test"]);
            Self { dir }
        }

        fn write(&self, rel: &str, content: &str) -> PathBuf {
            let path = self.dir.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&path, content).unwrap();
            path
        }

        fn commit(&self, msg: &str) {
            git(&self.dir, &["add", "-A"]);
            git(&self.dir, &["commit", "-q", "-m", msg]);
        }
    }

    impl Drop for TempGitRepo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn git(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .current_dir(dir)
            .args(args)
            .status()
            .expect("git must be installed");
        assert!(status.success(), "git {args:?} failed");
    }

    fn sample_finding(
        code: &str,
        file: &str,
        line: Option<usize>,
        symbol: Option<&str>,
        severity: Severity,
        fix: &str,
    ) -> Finding {
        Finding {
            code: code.to_string(),
            check: "test-check".to_string(),
            severity,
            language: Some("rust".to_string()),
            file: file.to_string(),
            line,
            symbol: symbol.map(str::to_string),
            message: "Test finding message".to_string(),
            fix: fix.to_string(),
        }
    }

    fn code_action_request(id: i64, uri: &str, line: u64) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "textDocument/codeAction",
            "params": {
                "textDocument": { "uri": uri },
                "range": {
                    "start": { "line": line, "character": 0 },
                    "end": { "line": line, "character": 10 }
                },
                "context": { "diagnostics": [] }
            }
        })
    }

    #[test]
    fn frame_round_trip_with_multibyte_utf8_and_extra_headers() {
        let msg = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "test/echo",
            "params": { "text": "café keenrule 🎯 — ok" }
        });
        let mut wire = Vec::new();
        write_lsp_message(&mut wire, &msg).expect("write should succeed");

        let body_bytes = serde_json::to_vec(&msg).expect("serialize");
        let expected_header = format!("Content-Length: {}\r\n\r\n", body_bytes.len());
        assert!(wire.starts_with(expected_header.as_bytes()));

        let mut cursor = Cursor::new(wire);
        assert_eq!(read_lsp_message(&mut cursor).unwrap(), Some(msg.clone()));
        assert_eq!(read_lsp_message(&mut cursor).unwrap(), None);

        // Extra headers like Content-Type are ignored cleanly.
        let raw = format!(
            "Content-Type: application/vscode-jsonrpc; charset=utf-8\r\ncontent-length: {}\r\n\r\n{}",
            body_bytes.len(),
            String::from_utf8(body_bytes).unwrap()
        );
        let mut cursor = Cursor::new(raw.into_bytes());
        assert_eq!(read_lsp_message(&mut cursor).unwrap(), Some(msg));
    }

    #[test]
    fn uri_and_path_round_trip() {
        let unix = Path::new("/Users/dev/my project/src/lib.rs");
        let unix_uri = path_to_uri(unix);
        assert_eq!(unix_uri, "file:///Users/dev/my%20project/src/lib.rs");
        assert_eq!(uri_to_path(&unix_uri), Some(unix.to_path_buf()));

        let utf8 = Path::new("/Users/café/file.rs");
        let utf8_uri = path_to_uri(utf8);
        assert_eq!(uri_to_path(&utf8_uri), Some(utf8.to_path_buf()));

        let win_uri = "file:///C:/Users/My%20Name/repo/main.rs";
        assert_eq!(
            uri_to_path(win_uri),
            Some(PathBuf::from("C:/Users/My Name/repo/main.rs"))
        );

        assert_eq!(uri_to_path("https://example.com/a.rs"), None);
        assert_eq!(uri_to_path("file://remote-host/share/a.rs"), None);
    }

    #[test]
    fn lifecycle_and_unknown_methods() {
        let mut server = LspServer::new();

        let init = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "rootUri": "file:///tmp/my%20repo" }
        }));
        assert_eq!(init.len(), 1);
        assert_eq!(server.root, Some(PathBuf::from("/tmp/my repo")));
        assert_eq!(
            init[0]["result"]["serverInfo"]["name"],
            json!("keenrule")
        );
        assert_eq!(
            init[0]["result"]["capabilities"]["codeActionProvider"],
            json!(true)
        );
        assert_eq!(
            init[0]["result"]["capabilities"]["textDocumentSync"]["change"],
            json!(1)
        );
        assert_eq!(
            init[0]["result"]["capabilities"]["textDocumentSync"]["save"]["includeText"],
            json!(false)
        );

        let unknown_req = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "textDocument/hover"
        }));
        assert_eq!(unknown_req.len(), 1);
        assert_eq!(unknown_req[0]["error"]["code"], json!(-32601));

        let unknown_notif = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "$/setTrace",
            "params": {}
        }));
        assert!(unknown_notif.is_empty());

        let shutdown = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "shutdown"
        }));
        assert_eq!(shutdown.len(), 1);
        assert_eq!(shutdown[0]["result"], Value::Null);
        assert!(!server.is_exit_requested());

        let exit = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "exit"
        }));
        assert!(exit.is_empty());
        assert!(server.is_exit_requested());
    }

    #[test]
    fn publishes_diagnostics_and_clears_stale_entries() {
        let mut server = LspServer::new();
        let root = Path::new("/tmp/repo");

        let first = server.publish_findings(
            root,
            &[
                sample_finding(
                    "KEEN001",
                    "src/a.rs",
                    Some(12),
                    Some("compute"),
                    Severity::Error,
                    "Add unit test for compute",
                ),
                sample_finding(
                    "KEEN001",
                    "src/b.rs",
                    None,
                    Some("compute"),
                    Severity::Warning,
                    "Check warnings",
                ),
            ],
        );
        assert_eq!(first.len(), 2);
        assert_eq!(first[0]["method"], "textDocument/publishDiagnostics");
        assert_eq!(first[0]["params"]["uri"], "file:///tmp/repo/src/a.rs");
        let diag_a = &first[0]["params"]["diagnostics"][0];
        assert_eq!(diag_a["range"]["start"]["line"], 11);
        assert_eq!(diag_a["range"]["end"]["character"], 120);
        assert_eq!(diag_a["severity"], 1);
        assert_eq!(diag_a["source"], "keenrule");
        assert_eq!(diag_a["code"], "KEEN001");
        assert_eq!(
            diag_a["message"],
            "Test finding message\nFix: Add unit test for compute"
        );

        let diag_b = &first[1]["params"]["diagnostics"][0];
        assert_eq!(diag_b["range"]["start"]["line"], 0);
        assert_eq!(diag_b["severity"], 2);

        // Next scan clears both stale files with empty diagnostics arrays.
        let second = server.publish_findings(root, &[]);
        assert_eq!(second.len(), 2);
        assert_eq!(second[0]["params"]["uri"], "file:///tmp/repo/src/a.rs");
        assert_eq!(second[0]["params"]["diagnostics"], json!([]));
        assert_eq!(second[1]["params"]["uri"], "file:///tmp/repo/src/b.rs");
        assert_eq!(second[1]["params"]["diagnostics"], json!([]));

        // Subsequent clean scan emits no redundant clears.
        assert!(server.publish_findings(root, &[]).is_empty());
    }

    #[test]
    fn clean_tree_did_open_scans_single_file_and_dedups_and_clears_on_save() {
        let repo = TempGitRepo::new("clean_open");
        let py_test = repo.write(
            "tests/test_sample.py",
            "def test_empty():\n    x = 1 + 1\n\ndef test_tautology():\n    assert True\n",
        );
        let dockerfile = repo.write("Dockerfile", "FROM alpine:latest\n");
        let k8s = repo.write(
            "k8s/pod.yaml",
            "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - name: app\n    image: nginx:1.25\n    securityContext:\n      privileged: true\n",
        );
        let secret_key = format!("AKIA{}", "Z9Q2M7K4P8R1W3N6");
        let secrets_file = repo.write("src/creds.py", &format!("KEY = \"{secret_key}\"\n"));
        repo.commit("committed violations");

        let mut server = LspServer::new();
        let root_uri = path_to_uri(&repo.dir);
        server.handle_message(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "rootUri": root_uri }
        }));

        // Opening clean committed Python test emits KEEN004 and KEEN005.
        let py_uri = path_to_uri(&py_test);
        let open_py = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": { "textDocument": { "uri": py_uri } }
        }));
        assert_eq!(open_py.len(), 1);
        assert_eq!(open_py[0]["params"]["uri"], py_uri);
        let py_codes: Vec<&str> = open_py[0]["params"]["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["code"].as_str().unwrap())
            .collect();
        assert_eq!(py_codes, vec!["KEEN004", "KEEN005"]);

        // Opening Dockerfile keeps py diagnostics and adds KEEN008.
        let docker_uri = path_to_uri(&dockerfile);
        let open_docker = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": { "textDocument": { "uri": docker_uri } }
        }));
        let docker_notif = open_docker
            .iter()
            .find(|m| m["params"]["uri"] == docker_uri)
            .expect("Dockerfile diagnostics");
        assert!(
            docker_notif["params"]["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["code"] == "KEEN008")
        );
        assert!(open_docker.iter().any(|m| m["params"]["uri"] == py_uri));

        // Opening K8s pod and secret file emit KEEN008 and KEEN007.
        let k8s_uri = path_to_uri(&k8s);
        let open_k8s = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": { "textDocument": { "uri": k8s_uri } }
        }));
        let k8s_notif = open_k8s
            .iter()
            .find(|m| m["params"]["uri"] == k8s_uri)
            .expect("k8s diagnostics");
        assert!(
            k8s_notif["params"]["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["code"] == "KEEN008" && d["data"]["symbol"] == "privileged")
        );

        let secret_uri = path_to_uri(&secrets_file);
        let open_secret = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": { "textDocument": { "uri": secret_uri } }
        }));
        let secret_notif = open_secret
            .iter()
            .find(|m| m["params"]["uri"] == secret_uri)
            .expect("secret diagnostics");
        assert!(
            secret_notif["params"]["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["code"] == "KEEN007")
        );

        // Dirtying the Python test so both run_checks and single-file scan see it must dedup.
        repo.write(
            "tests/test_sample.py",
            "def test_empty():\n    x = 1 + 2\n\ndef test_tautology():\n    assert True\n",
        );
        let save_dirty = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didSave",
            "params": { "textDocument": { "uri": py_uri } }
        }));
        let py_after_dirty = save_dirty
            .iter()
            .find(|m| m["params"]["uri"] == py_uri)
            .expect("dirty py diagnostics");
        assert_eq!(py_after_dirty["params"]["diagnostics"].as_array().unwrap().len(), 2);

        // Fixing the Python test and saving clears its diagnostics immediately.
        repo.write(
            "tests/test_sample.py",
            "def test_empty():\n    assert 1 + 2 == 3\n\ndef test_tautology():\n    assert 2 * 2 == 4\n",
        );
        let save_clean = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didSave",
            "params": { "textDocument": { "uri": py_uri } }
        }));
        let cleared = save_clean
            .iter()
            .find(|m| m["params"]["uri"] == py_uri)
            .expect("cleared notification for py");
        assert_eq!(cleared["params"]["diagnostics"], json!([]));

        // Closing Dockerfile clears its diagnostics.
        let close_docker = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didClose",
            "params": { "textDocument": { "uri": docker_uri } }
        }));
        let docker_cleared = close_docker
            .iter()
            .find(|m| m["params"]["uri"] == docker_uri)
            .expect("cleared notification for Dockerfile");
        assert_eq!(docker_cleared["params"]["diagnostics"], json!([]));
    }

    #[test]
    fn code_action_emits_real_workspace_edits_and_skips_non_editable_findings() {
        let repo = TempGitRepo::new("quickfixes");
        let rs_file = repo.write("src/dead.rs", "fn unused() -> i32 { 1 }\n");
        let py_file = repo.write("src/dead.py", "def unused():\n    return 1\n");
        let sql_file = repo.write("db/dead.sql", "CREATE FUNCTION unused() RETURNS int AS $$ SELECT 1; $$ LANGUAGE sql;\n");
        let k8s_file = repo.write(
            "k8s/deploy.yaml",
            concat!(
                "privileged: true\r\n",
                "allowPrivilegeEscalation: \"true\"\n",
                "runAsUser: 0\n",
            ),
        );
        let ci_file = repo.write(
            ".github/workflows/ci.yml",
            concat!(
                "      - continue-on-error: true\n",
                "  allow_failure: TRUE # comment\n",
                "  privileged: false\n",
            ),
        );

        let mut server = LspServer::new();
        server.publish_findings(
            &repo.dir,
            &[
                sample_finding("KEEN006", "src/dead.rs", Some(1), Some("unused"), Severity::Error, "ignore"),
                sample_finding("KEEN006", "src/dead.py", Some(1), Some("unused"), Severity::Error, "ignore"),
                sample_finding("KEEN006", "db/dead.sql", Some(1), Some("unused"), Severity::Error, "ignore"),
                sample_finding("KEEN001", "src/dead.rs", Some(1), Some("unused"), Severity::Error, "Add test"),
                sample_finding("KEEN008", "k8s/deploy.yaml", Some(1), Some("privileged"), Severity::Error, "fix"),
                sample_finding("KEEN008", "k8s/deploy.yaml", Some(2), Some("allowPrivilegeEscalation"), Severity::Error, "fix"),
                sample_finding("KEEN008", "k8s/deploy.yaml", Some(3), Some("runAsUser: 0"), Severity::Error, "fix"),
                sample_finding("KEEN008", ".github/workflows/ci.yml", Some(1), Some("continue-on-error"), Severity::Error, "fix"),
                sample_finding("KEEN008", ".github/workflows/ci.yml", Some(2), Some("allow_failure"), Severity::Error, "fix"),
                sample_finding("KEEN008", ".github/workflows/ci.yml", Some(3), Some("privileged"), Severity::Error, "fix"),
            ],
        );

        // KEEN006 Rust gets // keenrule:ignore; KEEN001 on the exact same line emits NO no-op quickfix.
        let rs_uri = path_to_uri(&rs_file);
        let rs_actions = server.handle_message(&code_action_request(1, &rs_uri, 0))[0]["result"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(rs_actions.len(), 1);
        assert_eq!(rs_actions[0]["kind"], "quickfix");
        assert_eq!(
            rs_actions[0]["title"],
            "Keenrule [KEEN006]: Mark dynamic entrypoint with keenrule:ignore"
        );
        let rs_edit = &rs_actions[0]["edit"]["changes"][&rs_uri][0];
        assert_eq!(rs_edit["range"]["start"], json!({ "line": 0, "character": 24 }));
        assert_eq!(rs_edit["range"]["end"], json!({ "line": 0, "character": 24 }));
        assert_eq!(rs_edit["newText"], " // keenrule:ignore");

        // KEEN006 Python gets # keenrule:ignore; SQL gets -- keenrule:ignore.
        let py_uri = path_to_uri(&py_file);
        let py_actions = server.handle_message(&code_action_request(2, &py_uri, 0))[0]["result"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(py_actions.len(), 1);
        assert_eq!(
            py_actions[0]["edit"]["changes"][&py_uri][0]["newText"],
            " # keenrule:ignore"
        );

        let sql_uri = path_to_uri(&sql_file);
        let sql_actions = server.handle_message(&code_action_request(3, &sql_uri, 0))[0]["result"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(sql_actions.len(), 1);
        assert_eq!(
            sql_actions[0]["edit"]["changes"][&sql_uri][0]["newText"],
            " -- keenrule:ignore"
        );

        // KEEN008 privileged (CRLF) and allowPrivilegeEscalation (quoted) produce exact `false` edits.
        let k8s_uri = path_to_uri(&k8s_file);
        let priv_actions = server.handle_message(&code_action_request(4, &k8s_uri, 0))[0]["result"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(priv_actions.len(), 1);
        assert_eq!(
            priv_actions[0]["edit"]["changes"][&k8s_uri][0],
            json!({
                "range": { "start": { "line": 0, "character": 12 }, "end": { "line": 0, "character": 16 } },
                "newText": "false"
            })
        );

        let esc_actions = server.handle_message(&code_action_request(5, &k8s_uri, 1))[0]["result"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(esc_actions.len(), 1);
        assert_eq!(
            esc_actions[0]["edit"]["changes"][&k8s_uri][0],
            json!({
                "range": { "start": { "line": 1, "character": 27 }, "end": { "line": 1, "character": 31 } },
                "newText": "false"
            })
        );

        // Non-deterministic KEEN008 (runAsUser: 0) emits NO quickfix.
        let run_as_actions = server.handle_message(&code_action_request(6, &k8s_uri, 2))[0]["result"]
            .as_array()
            .unwrap()
            .clone();
        assert!(run_as_actions.is_empty());

        // KEEN008 continue-on-error (list item) and allow_failure (uppercase + comment) replace only true.
        let ci_uri = path_to_uri(&ci_file);
        let coe_actions = server.handle_message(&code_action_request(7, &ci_uri, 0))[0]["result"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(coe_actions.len(), 1);
        assert_eq!(
            coe_actions[0]["edit"]["changes"][&ci_uri][0],
            json!({
                "range": { "start": { "line": 0, "character": 27 }, "end": { "line": 0, "character": 31 } },
                "newText": "false"
            })
        );

        let af_actions = server.handle_message(&code_action_request(8, &ci_uri, 1))[0]["result"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(af_actions.len(), 1);
        assert_eq!(
            af_actions[0]["edit"]["changes"][&ci_uri][0],
            json!({
                "range": { "start": { "line": 1, "character": 17 }, "end": { "line": 1, "character": 21 } },
                "newText": "false"
            })
        );

        // Already-false line emits NO no-op edit.
        let already_false = server.handle_message(&code_action_request(9, &ci_uri, 2))[0]["result"]
            .as_array()
            .unwrap()
            .clone();
        assert!(already_false.is_empty());

        // Non-overlapping range returns empty array.
        let miss = server.handle_message(&code_action_request(10, &rs_uri, 20));
        assert_eq!(miss[0]["result"], json!([]));
    }

    #[test]
    fn did_change_scans_unsaved_buffers_without_disk_writes_and_powers_code_actions() {
        let repo = TempGitRepo::new("unsaved_did_change");
        let py_test = repo.write("tests/test_live.py", "def test_ok():\n    assert len(\"ok\") == 2\n");
        let wf = repo.write(
            "k8s/deploy.yaml",
            "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: app:1.0\n          securityContext:\n            privileged: false\n",
        );
        repo.commit("clean baseline");

        let mut server = LspServer::new();
        let root_uri = path_to_uri(&repo.dir);
        server.handle_message(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "rootUri": root_uri }
        }));

        // Opening the clean test file emits no diagnostics yet and tracks the buffer.
        let py_uri = path_to_uri(&py_test);
        let open_py = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": py_uri,
                    "text": "def test_ok():\n    assert len(\"ok\") == 2\n"
                }
            }
        }));
        assert!(open_py.is_empty());
        assert!(server.open_buffers.contains_key(&py_test));

        // Typing an assertion-free test in memory immediately emits KEEN004 without touching disk.
        let bad_py = "def test_empty():\n    x = 1 + 1\n";
        let change_py = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didChange",
            "params": {
                "textDocument": { "uri": py_uri },
                "contentChanges": [{ "text": bad_py }]
            }
        }));
        assert_eq!(change_py.len(), 1);
        assert_eq!(change_py[0]["params"]["uri"], py_uri);
        assert_eq!(change_py[0]["params"]["diagnostics"][0]["code"], "KEEN004");
        assert!(fs::read_to_string(&py_test).unwrap().contains("assert len(\"ok\") == 2"));

        // Fixing it in a subsequent didChange clears KEEN004 immediately.
        let fix_py = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didChange",
            "params": {
                "textDocument": { "uri": py_uri },
                "contentChanges": [
                    { "text": "def test_intermediate():\n    pass\n" },
                    { "text": "def test_empty():\n    assert 1 + 1 == 2\n" }
                ]
            }
        }));
        assert_eq!(fix_py.len(), 1);
        assert_eq!(fix_py[0]["params"]["diagnostics"], json!([]));

        // Unsaved K8s edit emits KEEN008 and codeAction builds WorkspaceEdit from open_buffers.
        let wf_uri = path_to_uri(&wf);
        let bad_wf = "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: app:1.0\n          securityContext:\n            privileged: true\n";
        let change_wf = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didChange",
            "params": {
                "textDocument": { "uri": wf_uri },
                "contentChanges": [{ "text": bad_wf }]
            }
        }));
        assert_eq!(change_wf.len(), 1);
        assert!(
            change_wf[0]["params"]["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["code"] == "KEEN008" && d["data"]["symbol"] == "privileged")
        );
        assert!(
            fs::read_to_string(&wf)
                .unwrap()
                .contains("privileged: false")
        );

        let wf_actions = server.handle_message(&code_action_request(2, &wf_uri, 9))[0]["result"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(wf_actions.len(), 1);
        assert_eq!(
            wf_actions[0]["edit"]["changes"][&wf_uri][0],
            json!({
                "range": { "start": { "line": 9, "character": 24 }, "end": { "line": 9, "character": 28 } },
                "newText": "false"
            })
        );

        // didClose removes the buffer from open_buffers and clears its single-file diagnostics.
        let close_wf = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didClose",
            "params": { "textDocument": { "uri": wf_uri } }
        }));
        assert!(!server.open_buffers.contains_key(&wf));
        assert!(!server.single_file_findings.contains_key(&wf));
        let cleared_wf = close_wf
            .iter()
            .find(|m| m["params"]["uri"] == wf_uri)
            .expect("cleared workflow diagnostics");
        assert_eq!(cleared_wf["params"]["diagnostics"], json!([]));
    }

    #[test]
    fn clean_tree_did_open_emits_cached_keen006_and_skips_when_buffer_diverges() {
        let repo = TempGitRepo::new("cached_keen006");
        let dead_src = "fn orphan_helper() -> i32 {\n    42\n}\n\npub fn live_fn() -> i32 {\n    1\n}\n";
        let dead_rs = repo.write("src/helper.rs", dead_src);
        repo.write("src/main.rs", "fn main() { let _ = live_fn(); }\n");
        repo.commit("committed dead code");

        let mut server = LspServer::new();
        let root_uri = path_to_uri(&repo.dir);
        server.handle_message(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "rootUri": root_uri }
        }));

        // Opening the clean committed file populates/reads .keenrule/cache.json and surfaces KEEN006.
        let dead_uri = path_to_uri(&dead_rs);
        let open_dead = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": { "uri": dead_uri, "text": dead_src }
            }
        }));
        let notif = open_dead
            .iter()
            .find(|m| m["params"]["uri"] == dead_uri)
            .expect("lib.rs diagnostics");
        let symbols: Vec<&str> = notif["params"]["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| d["code"] == "KEEN006")
            .map(|d| d["data"]["symbol"].as_str().unwrap())
            .collect();
        assert_eq!(symbols, vec!["orphan_helper"]);

        // Divergent unsaved text on didOpen skips stale cached KEEN006.
        let modified_src = "pub fn live_fn() -> i32 {\n    1\n}\n";
        let reopen_diverged = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": { "uri": dead_uri, "text": modified_src }
            }
        }));
        let cleared = reopen_diverged
            .iter()
            .find(|m| m["params"]["uri"] == dead_uri)
            .expect("cleared lib.rs diagnostics");
        assert_eq!(cleared["params"]["diagnostics"], json!([]));
    }

    #[test]
    fn did_open_strips_stale_disk_findings_scans_agent_secrets_and_handles_utf8_yaml() {
        assert_eq!(replace_yaml_bool_true("privileged: abcé", "privileged"), None);

        let repo = TempGitRepo::new("lsp_polish");
        let secret_key = format!("AKIA{}", "Z9Q2M7K4P8R1W3N6");
        let claude_cfg = repo.write(
            ".claude/settings.json",
            &format!("{{ \"env\": {{ \"AWS_KEY\": \"{secret_key}\" }} }}\n"),
        );
        repo.commit("base");

        // Write a new untracked test with a KEEN004 violation on disk, then open with a fixed buffer.
        let py_test = repo.write("tests/test_buf.py", "def test_broken():\n    x = 1\n");

        let mut server = LspServer::new();
        let root_uri = path_to_uri(&repo.dir);
        server.handle_message(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "rootUri": root_uri }
        }));

        let py_uri = path_to_uri(&py_test);
        let open_fixed = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": py_uri,
                    "text": "def test_fixed():\n    assert 2 == 2\n"
                }
            }
        }));
        let py_diags: Vec<&Value> = open_fixed
            .iter()
            .filter(|m| m["params"]["uri"] == py_uri)
            .flat_map(|m| m["params"]["diagnostics"].as_array().into_iter().flatten())
            .collect();
        assert!(py_diags.is_empty(), "stale disk KEEN004 leaked: {py_diags:?}");

        // Opening `.claude/settings.json` must exempt agent secret paths from default_ignore_dirs.
        let claude_uri = path_to_uri(&claude_cfg);
        let open_claude = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": { "textDocument": { "uri": claude_uri } }
        }));
        let claude_notif = open_claude
            .iter()
            .find(|m| m["params"]["uri"] == claude_uri)
            .expect("claude settings diagnostics");
        assert!(
            claude_notif["params"]["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["code"] == "KEEN007"),
            "{claude_notif:?}"
        );
    }

    #[test]
    fn did_change_publishes_keen011_diagnostics_for_client_tsx_and_firestore_rules() {
        let repo = TempGitRepo::new("keen011_did_change");
        let tsx = repo.write(
            "src/components/Panel.tsx",
            "export function Panel() { return <div>ok</div>; }\n",
        );
        let rules = repo.write(
            "firestore.rules",
            "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /{document=**} {\n      allow read, write: if request.auth != null;\n    }\n  }\n}\n",
        );
        repo.commit("clean baseline");

        let mut server = LspServer::new();
        let root_uri = path_to_uri(&repo.dir);
        server.handle_message(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "rootUri": root_uri }
        }));

        // Unsaved client .tsx buffer referencing service-role key publishes KEEN011 Error.
        let tsx_uri = path_to_uri(&tsx);
        let bad_tsx = "export function Panel() {\n  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;\n  return <div>{key}</div>;\n}\n";
        let change_tsx = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didChange",
            "params": {
                "textDocument": { "uri": tsx_uri },
                "contentChanges": [{ "text": bad_tsx }]
            }
        }));
        assert_eq!(change_tsx.len(), 1, "{change_tsx:?}");
        assert_eq!(change_tsx[0]["params"]["uri"], tsx_uri);
        assert!(
            change_tsx[0]["params"]["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| {
                    d["code"] == "KEEN011"
                        && d["severity"] == 1
                        && d["data"]["symbol"] == "service-role-in-client"
                }),
            "{change_tsx:?}"
        );
        assert!(
            !fs::read_to_string(&tsx)
                .unwrap()
                .contains("SUPABASE_SERVICE_ROLE_KEY")
        );
        assert!(
            server
                .cached_ctx
                .as_ref()
                .is_some_and(|c| c.supabase_ctx.is_none()),
            "non-SQL didChange must not walk workspace for Supabase context"
        );

        // Unsaved firestore.rules buffer with open write publishes KEEN011 Error.
        let rules_uri = path_to_uri(&rules);
        let bad_rules = "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /{document=**} {\n      allow read, write: if true;\n    }\n  }\n}\n";
        let change_rules = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didChange",
            "params": {
                "textDocument": { "uri": rules_uri },
                "contentChanges": [{ "text": bad_rules }]
            }
        }));
        assert_eq!(change_rules.len(), 1, "{change_rules:?}");
        assert_eq!(change_rules[0]["params"]["uri"], rules_uri);
        assert!(
            change_rules[0]["params"]["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| {
                    d["code"] == "KEEN011"
                        && d["severity"] == 1
                        && d["data"]["symbol"] == "firebase-open-write"
                }),
            "{change_rules:?}"
        );
        assert!(fs::read_to_string(&rules).unwrap().contains("request.auth != null"));
    }
}
