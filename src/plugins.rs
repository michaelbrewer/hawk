use crate::config::ExternalPlugin;
use crate::report::{Finding, Severity};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_FINDINGS_PER_PLUGIN: usize = 200;
const OUTPUT_DIR_PLACEHOLDER: &str = "{output_dir}";
static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create() -> std::io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "keenrule-plugin-{}-{nanos}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginFormat {
    Auto,
    Sarif,
    Ruff,
    Oxlint,
    Shellcheck,
    Hadolint,
    Generic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PluginPreset {
    pub name: &'static str,
    pub command: &'static str,
    pub args: &'static [&'static str],
    pub languages: &'static [&'static str],
    pub format: PluginFormat,
    pub temp_output_file: Option<&'static str>,
    pub description: &'static str,
}

const BUILTIN_PRESETS: &[PluginPreset] = &[
    PluginPreset {
        name: "ruff",
        command: "ruff",
        args: &["check", "--output-format", "json", "--no-fix", "."],
        languages: &["python"],
        format: PluginFormat::Ruff,
        temp_output_file: None,
        description: "Python linter and code quality analyzer (JSON output).",
    },
    PluginPreset {
        name: "oxlint",
        command: "oxlint",
        args: &["--format", "json", "."],
        languages: &["typescript", "javascript"],
        format: PluginFormat::Oxlint,
        temp_output_file: None,
        description: "Fast JavaScript/TypeScript linter (JSON output).",
    },
    PluginPreset {
        name: "shellcheck",
        command: "shellcheck",
        args: &["--format=json"],
        languages: &["bash"],
        format: PluginFormat::Shellcheck,
        temp_output_file: None,
        description: "Shell script static analyzer (JSON output; pass target script paths in args).",
    },
    PluginPreset {
        name: "hadolint",
        command: "hadolint",
        args: &["--format", "json", "Dockerfile"],
        languages: &[],
        format: PluginFormat::Hadolint,
        temp_output_file: None,
        description: "Dockerfile linter (JSON output; override args for non-default Dockerfile paths).",
    },
    PluginPreset {
        name: "trivy",
        command: "trivy",
        args: &["fs", "--format", "sarif", "--quiet", "."],
        languages: &[],
        format: PluginFormat::Sarif,
        temp_output_file: None,
        description: "Filesystem vulnerability and misconfiguration scanner (SARIF output).",
    },
    PluginPreset {
        name: "zizmor",
        command: "zizmor",
        args: &["--format=sarif", "--offline", "."],
        languages: &[],
        format: PluginFormat::Sarif,
        temp_output_file: None,
        description: "GitHub Actions security analyzer (offline SARIF output).",
    },
    PluginPreset {
        name: "sqruff",
        command: "sqruff",
        args: &["lint", "--format", "json", "."],
        languages: &["sql"],
        format: PluginFormat::Auto,
        temp_output_file: None,
        description: "SQL linter and style checker (JSON output).",
    },
    PluginPreset {
        name: "golangci-lint",
        command: "golangci-lint",
        // Keep stdout pure SARIF JSON in golangci-lint v2 (stats default on).
        args: &["run", "--output.sarif.path=stdout", "--show-stats=false"],
        languages: &["go"],
        format: PluginFormat::Sarif,
        temp_output_file: None,
        description: "Go meta-linter aggregating govet, staticcheck, errcheck, unused (v2 SARIF output).",
    },
    PluginPreset {
        name: "phpstan",
        command: "phpstan",
        args: &["analyse", "--error-format=sarif", "--no-progress"],
        languages: &["php"],
        format: PluginFormat::Sarif,
        temp_output_file: None,
        description: "PHP static analyzer for types and dead code (SARIF output).",
    },
    PluginPreset {
        name: "swiftlint",
        command: "swiftlint",
        args: &["lint", "--reporter", "sarif"],
        languages: &["swift"],
        format: PluginFormat::Sarif,
        temp_output_file: None,
        description: "Swift linter and style analyzer (SARIF output).",
    },
    PluginPreset {
        name: "pmd",
        command: "pmd",
        args: &["check", "-d", ".", "-f", "sarif", "-R", "rulesets/java/quickstart.xml"],
        languages: &["java"],
        format: PluginFormat::Sarif,
        temp_output_file: None,
        description: "Java AST analyzer for bugs, code smells, and unused code (SARIF output).",
    },
    PluginPreset {
        name: "detekt",
        command: "detekt",
        args: &["--input", ".", "--report", "sarif:/dev/stdout"],
        languages: &["kotlin"],
        format: PluginFormat::Sarif,
        temp_output_file: None,
        description: "Kotlin AST static analyzer for complexity, smells, and bugs (SARIF output).",
    },
    PluginPreset {
        name: "tflint",
        command: "tflint",
        args: &["--format", "sarif"],
        languages: &["terraform"],
        format: PluginFormat::Sarif,
        temp_output_file: None,
        description: "Terraform/OpenTofu provider and syntax linter (SARIF output).",
    },
    PluginPreset {
        name: "checkov",
        command: "checkov",
        args: &["-d", ".", "-o", "sarif", "--quiet"],
        languages: &[],
        format: PluginFormat::Sarif,
        temp_output_file: None,
        description: "IaC security and compliance scanner for Terraform/K8s/Docker (SARIF output).",
    },
    PluginPreset {
        name: "wiz",
        command: "wizcli",
        args: &["iac", "scan", "--path", ".", "--format", "sarif"],
        languages: &["terraform"],
        format: PluginFormat::Sarif,
        temp_output_file: None,
        description: "Wiz CLI IaC scanner bridging static code to cloud context (SARIF output).",
    },
    PluginPreset {
        name: "knip",
        command: "knip",
        args: &["--reporter", "sarif", "--no-progress"],
        languages: &["typescript", "javascript"],
        format: PluginFormat::Sarif,
        temp_output_file: None,
        description: "JS/TS unused files, exports, and dependencies (SARIF on stdout).",
    },
    PluginPreset {
        name: "jscpd",
        command: "jscpd",
        args: &[
            ".",
            "--reporters",
            "sarif",
            "--output",
            OUTPUT_DIR_PLACEHOLDER,
            "--silent",
            "--no-tips",
        ],
        languages: &[],
        format: PluginFormat::Sarif,
        temp_output_file: Some("jscpd-report.sarif"),
        description: "Copy-paste duplication detector (SARIF report via isolated temp directory).",
    },
];

pub fn parse_format(s: &str) -> PluginFormat {
    match s.trim().to_ascii_lowercase().as_str() {
        "sarif" => PluginFormat::Sarif,
        "ruff" => PluginFormat::Ruff,
        "oxlint" => PluginFormat::Oxlint,
        "shellcheck" => PluginFormat::Shellcheck,
        "hadolint" => PluginFormat::Hadolint,
        "generic" => PluginFormat::Generic,
        _ => PluginFormat::Auto,
    }
}

pub fn builtin_presets() -> &'static [PluginPreset] {
    BUILTIN_PRESETS
}

pub fn resolve_preset(name: &str) -> Option<&'static PluginPreset> {
    let trimmed = name.trim();
    BUILTIN_PRESETS
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(trimmed))
}

struct ResolvedPlugin {
    name: String,
    command: String,
    args: Vec<String>,
    languages: Vec<String>,
    format: PluginFormat,
    temp_output_file: Option<&'static str>,
}

impl ResolvedPlugin {
    fn from_config(plugin: &ExternalPlugin) -> Self {
        let preset = if plugin.command.trim().is_empty() {
            resolve_preset(&plugin.name)
        } else {
            None
        };

        let command = match preset {
            Some(p) => p.command.to_string(),
            None => plugin.command.clone(),
        };
        let args = if plugin.args.is_empty() {
            preset
                .map(|p| p.args.iter().map(|s| (*s).to_string()).collect())
                .unwrap_or_default()
        } else {
            plugin.args.clone()
        };
        let languages = if plugin.languages.is_empty() {
            preset
                .map(|p| p.languages.iter().map(|s| (*s).to_string()).collect())
                .unwrap_or_default()
        } else {
            plugin.languages.clone()
        };
        let format = preset
            .map(|p| p.format)
            .unwrap_or_else(|| infer_format_from_meta(&plugin.name, &command));
        let temp_output_file = preset.and_then(|p| p.temp_output_file);

        Self {
            name: plugin.name.clone(),
            command,
            args,
            languages,
            format,
            temp_output_file,
        }
    }

    fn matches_languages(&self, detected: &BTreeSet<String>) -> bool {
        self.languages.is_empty()
            || self
                .languages
                .iter()
                .any(|l| detected.iter().any(|d| d.eq_ignore_ascii_case(l)))
    }
}

pub fn run_plugins(
    root: &Path,
    plugins: &[ExternalPlugin],
    languages_detected: &BTreeSet<String>,
    checks_run: &mut Vec<String>,
    findings: &mut Vec<Finding>,
) {
    let eligible: Vec<ResolvedPlugin> = plugins
        .iter()
        .map(ResolvedPlugin::from_config)
        .filter(|p| p.matches_languages(languages_detected))
        .collect();

    if eligible.is_empty() {
        return;
    }

    let results: Vec<(String, Vec<Finding>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = eligible
            .iter()
            .map(|ep| scope.spawn(move || execute_plugin(root, ep)))
            .collect();

        handles
            .into_iter()
            .zip(eligible.iter())
            .map(|(handle, ep)| {
                let check_name = format!("plugin:{}", ep.name);
                let plugin_findings = handle.join().unwrap_or_else(|_| {
                    vec![Finding {
                        code: "KEEN_PLUGIN".to_string(),
                        check: check_name.clone(),
                        severity: Severity::Error,
                        language: ep.languages.first().cloned(),
                        file: ".".to_string(),
                        line: None,
                        symbol: None,
                        message: format!("Plugin '{}' runner thread panicked.", ep.name),
                        fix: format!(
                            "Inspect plugin `{}` configuration in `.keenrule.toml` and re-run `keenrule check`.",
                            ep.name
                        ),
                        docs_url: None,
                    }]
                });
                (check_name, plugin_findings)
            })
            .collect()
    });

    for (check_name, plugin_findings) in results {
        checks_run.push(check_name);
        findings.extend(plugin_findings);
    }
}

fn execute_plugin(root: &Path, plugin: &ResolvedPlugin) -> Vec<Finding> {
    let check_name = format!("plugin:{}", plugin.name);
    let lang = plugin.languages.first().map(String::as_str);

    let (temp_report, resolved_args) = if let Some(filename) = plugin.temp_output_file
        && plugin
            .args
            .iter()
            .any(|arg| arg.contains(OUTPUT_DIR_PLACEHOLDER))
    {
        let guard = match TempDirGuard::create() {
            Ok(g) => g,
            Err(e) => {
                return vec![Finding {
                    code: "KEEN_PLUGIN".to_string(),
                    check: check_name,
                    severity: Severity::Error,
                    language: lang.map(str::to_string),
                    file: ".keenrule.toml".to_string(),
                    line: None,
                    symbol: None,
                    message: format!(
                        "Failed to create isolated temp directory for plugin '{}': {e}",
                        plugin.name
                    ),
                    fix: "Check temporary directory permissions and available disk space, then re-run `keenrule check`.".to_string(),
                    docs_url: None,
                }];
            }
        };
        let dir_str = guard.0.to_string_lossy().into_owned();
        let args = plugin
            .args
            .iter()
            .map(|arg| arg.replace(OUTPUT_DIR_PLACEHOLDER, &dir_str))
            .collect();
        (Some((guard, filename)), args)
    } else {
        (None, plugin.args.clone())
    };

    // Strictly argv-only execution with null stdin so plugins never hang or corrupt LSP/MCP stdio.
    let output = match Command::new(&plugin.command)
        .args(&resolved_args)
        .current_dir(root)
        .stdin(Stdio::null())
        .output()
    {
        Ok(out) => out,
        Err(e) => {
            return vec![Finding {
                code: "KEEN_PLUGIN".to_string(),
                check: check_name,
                severity: Severity::Error,
                language: lang.map(str::to_string),
                file: ".keenrule.toml".to_string(),
                line: None,
                symbol: None,
                message: format!(
                    "Failed to execute plugin '{}' (`{}`): {e}",
                    plugin.name, plugin.command
                ),
                fix: format!(
                    "Install `{}` on PATH and re-run `keenrule check` (do not remove `[[plugins]]` in `.keenrule.toml` in the same PR).",
                    plugin.command
                ),
                docs_url: None,
            }];
        }
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    let parsed = parse_plugin_output(&plugin.name, plugin.format, lang, root, &stdout);
    if !parsed.is_empty() {
        return parsed;
    }

    if let Some((ref guard, filename)) = temp_report {
        let report_path = guard.0.join(filename);
        if std::fs::symlink_metadata(&report_path).is_ok_and(|m| m.file_type().is_file())
            && let Ok(report) = std::fs::read_to_string(&report_path)
        {
            let from_file = parse_plugin_output(&plugin.name, plugin.format, lang, root, &report);
            if !from_file.is_empty() {
                return from_file;
            }
        }
    }

    if !output.status.success() {
        let exit_desc = output
            .status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".to_string());
        return vec![generic_exit_finding(
            &plugin.name,
            &plugin.command,
            &plugin.args,
            lang,
            &exit_desc,
            &stdout,
            &stderr,
        )];
    }

    Vec::new()
}

fn generic_exit_finding(
    plugin_name: &str,
    command: &str,
    args: &[String],
    language: Option<&str>,
    exit_desc: &str,
    stdout: &str,
    stderr: &str,
) -> Finding {
    let stderr_trim = stderr.trim();
    let stdout_trim = stdout.trim();
    let snippet = match (stderr_trim.is_empty(), stdout_trim.is_empty()) {
        (false, true) => truncate_snippet(stderr_trim, 400),
        (true, false) => truncate_snippet(stdout_trim, 400),
        (false, false) => truncate_snippet(&format!("{stderr_trim}\n{stdout_trim}"), 400),
        (true, true) => "(no output)".to_string(),
    };
    let cmd_display = if args.is_empty() {
        command.to_string()
    } else {
        format!("{command} {}", args.join(" "))
    };

    Finding {
        code: "KEEN_PLUGIN".to_string(),
        check: format!("plugin:{plugin_name}"),
        severity: Severity::Error,
        language: language.map(str::to_string),
        file: ".".to_string(),
        line: None,
        symbol: None,
        message: format!("Plugin '{plugin_name}' exited with code {exit_desc}: {snippet}"),
        fix: format!(
            "Run `{cmd_display}` locally, resolve the reported issues, and re-run `keenrule check`."
        ),
        docs_url: None,
    }
}

pub fn parse_plugin_output(
    plugin_name: &str,
    format: PluginFormat,
    language: Option<&str>,
    root: &Path,
    stdout: &str,
) -> Vec<Finding> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() || format == PluginFormat::Generic {
        return Vec::new();
    }

    let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
        return Vec::new();
    };

    let check_name = format!("plugin:{plugin_name}");
    let mut findings = match format {
        PluginFormat::Sarif => parse_sarif(&value, plugin_name, &check_name, language, root),
        PluginFormat::Ruff => parse_ruff(&value, plugin_name, &check_name, language, root),
        PluginFormat::Oxlint => parse_oxlint(&value, plugin_name, &check_name, language, root),
        PluginFormat::Shellcheck => {
            parse_shellcheck(&value, plugin_name, &check_name, language, root)
        }
        PluginFormat::Hadolint => parse_hadolint(&value, plugin_name, &check_name, language, root),
        PluginFormat::Auto => parse_auto(&value, plugin_name, &check_name, language, root),
        PluginFormat::Generic => Vec::new(),
    };

    if findings.len() > MAX_FINDINGS_PER_PLUGIN {
        let omitted = findings.len() - (MAX_FINDINGS_PER_PLUGIN - 1);
        findings.truncate(MAX_FINDINGS_PER_PLUGIN - 1);
        findings.push(Finding {
            code: "KEEN_PLUGIN".to_string(),
            check: check_name,
            severity: Severity::Warning,
            language: language.map(str::to_string),
            file: ".".to_string(),
            line: None,
            symbol: None,
            message: format!(
                "Truncated {omitted} additional findings from plugin '{plugin_name}' (cap: {MAX_FINDINGS_PER_PLUGIN})."
            ),
            fix: "Run the configured plugin command directly after fixing the reported items to inspect remaining findings."
                .to_string(),
            docs_url: None,
        });
    }

    findings
}

fn parse_auto(
    value: &Value,
    plugin_name: &str,
    check_name: &str,
    language: Option<&str>,
    root: &Path,
) -> Vec<Finding> {
    if is_sarif(value) {
        return parse_sarif(value, plugin_name, check_name, language, root);
    }
    if value.get("diagnostics").is_some_and(Value::is_array) {
        return parse_oxlint(value, plugin_name, check_name, language, root);
    }
    if value
        .get("files")
        .and_then(Value::as_array)
        .is_some_and(|files| {
            files
                .first()
                .is_some_and(|f| f.get("violations").is_some_and(Value::is_array))
        })
    {
        return parse_sqruff(value, plugin_name, check_name, language, root);
    }
    if let Some(items) = value.as_array()
        && let Some(first) = items.first()
    {
        if first.get("filename").is_some()
            && first.get("location").is_some()
            && first.get("code").is_some()
        {
            return parse_ruff(value, plugin_name, check_name, language, root);
        }
        if first.get("file").is_some()
            && first.get("line").is_some()
            && first.get("level").is_some()
            && first.get("code").is_some()
            && first.get("message").is_some()
        {
            return if first.get("code").is_some_and(Value::is_number) {
                parse_shellcheck(value, plugin_name, check_name, language, root)
            } else {
                parse_hadolint(value, plugin_name, check_name, language, root)
            };
        }
    }
    Vec::new()
}

fn is_sarif(value: &Value) -> bool {
    let has_runs = value.get("runs").is_some_and(Value::is_array);
    let schema_matches = value
        .get("$schema")
        .and_then(Value::as_str)
        .is_some_and(|s| s.to_ascii_lowercase().contains("sarif"));
    has_runs || schema_matches
}

fn parse_sarif(
    value: &Value,
    plugin_name: &str,
    check_name: &str,
    language: Option<&str>,
    root: &Path,
) -> Vec<Finding> {
    let Some(runs) = value.get("runs").and_then(Value::as_array) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for run in runs {
        let mut rule_meta: HashMap<&str, &Value> = HashMap::new();
        if let Some(rules) = run
            .pointer("/tool/driver/rules")
            .and_then(Value::as_array)
        {
            for rule in rules {
                if let Some(id) = rule.get("id").and_then(Value::as_str) {
                    rule_meta.insert(id, rule);
                }
            }
        }

        let Some(results) = run.get("results").and_then(Value::as_array) else {
            continue;
        };

        for result in results {
            let rule_id = result
                .get("ruleId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let rule = rule_id.and_then(|id| rule_meta.get(id).copied());

            let level = result.get("level").and_then(Value::as_str).or_else(|| {
                rule.and_then(|r| {
                    r.pointer("/defaultConfiguration/level")
                        .and_then(Value::as_str)
                })
            });
            let severity = map_level_severity(level);

            let message = result
                .pointer("/message/text")
                .and_then(Value::as_str)
                .or_else(|| {
                    rule.and_then(|r| r.pointer("/shortDescription/text").and_then(Value::as_str))
                })
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Reported issue")
                .to_string();

            let phys = result
                .get("locations")
                .and_then(Value::as_array)
                .and_then(|locs| locs.first())
                .and_then(|loc| loc.get("physicalLocation"));

            let file = phys
                .and_then(|p| p.pointer("/artifactLocation/uri").and_then(Value::as_str))
                .map(|uri| normalize_path(uri, root))
                .unwrap_or_else(|| ".".to_string());
            let line = phys
                .and_then(|p| p.pointer("/region/startLine"))
                .and_then(parse_line_number);

            let fix = result
                .pointer("/fixes/0/description/text")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| {
                    rule.and_then(|r| r.pointer("/help/text").and_then(Value::as_str))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|t| truncate_snippet(t, 240))
                })
                .or_else(|| {
                    rule.and_then(|r| r.get("helpUri").and_then(Value::as_str))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|uri| format!("See {uri} for remediation guidance."))
                })
                .unwrap_or_else(|| default_fix(plugin_name, rule_id, &file));

            out.push(Finding {
                code: format_rule_code(rule_id),
                check: check_name.to_string(),
                severity,
                language: language.map(str::to_string),
                file,
                line,
                symbol: rule_id.map(str::to_string),
                message,
                fix,
                docs_url: None,
            });
        }
    }

    out
}

fn parse_ruff(
    value: &Value,
    plugin_name: &str,
    check_name: &str,
    language: Option<&str>,
    root: &Path,
) -> Vec<Finding> {
    let Some(items) = value.as_array() else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for item in items {
        let Some(filename) = item.get("filename").and_then(Value::as_str) else {
            continue;
        };
        let rule_id = item
            .get("code")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let file = normalize_path(filename, root);
        let line = item
            .pointer("/location/row")
            .and_then(parse_line_number);
        let message = item
            .get("message")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Ruff violation")
            .to_string();

        let fix = item
            .pointer("/fix/message")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|m| format!("{m}."))
            .or_else(|| {
                item.get("url")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|url| format!("Fix `{file}` per {url} or run `ruff check --fix`."))
            })
            .unwrap_or_else(|| default_fix(plugin_name, rule_id, &file));

        out.push(Finding {
            code: format_rule_code(rule_id),
            check: check_name.to_string(),
            severity: Severity::Error,
            language: language.map(str::to_string),
            file,
            line,
            symbol: rule_id.map(str::to_string),
            message,
            fix,
            docs_url: None,
        });
    }

    out
}

fn parse_oxlint(
    value: &Value,
    plugin_name: &str,
    check_name: &str,
    language: Option<&str>,
    root: &Path,
) -> Vec<Finding> {
    let Some(diags) = value.get("diagnostics").and_then(Value::as_array) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for diag in diags {
        let Some(filename) = diag.get("filename").and_then(Value::as_str) else {
            continue;
        };
        let rule_id = diag
            .get("code")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let file = normalize_path(filename, root);
        let line = diag
            .pointer("/labels/0/span/line")
            .or_else(|| diag.get("line"))
            .and_then(parse_line_number);
        let severity = map_level_severity(diag.get("severity").and_then(Value::as_str));
        let message = diag
            .get("message")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Oxlint diagnostic")
            .to_string();

        let fix = diag
            .get("help")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                diag.get("url")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|url| format!("See {url} and update `{file}`."))
            })
            .unwrap_or_else(|| default_fix(plugin_name, rule_id, &file));

        out.push(Finding {
            code: format_rule_code(rule_id),
            check: check_name.to_string(),
            severity,
            language: language.map(str::to_string),
            file,
            line,
            symbol: rule_id.map(str::to_string),
            message,
            fix,
            docs_url: None,
        });
    }

    out
}

fn parse_shellcheck(
    value: &Value,
    plugin_name: &str,
    check_name: &str,
    language: Option<&str>,
    root: &Path,
) -> Vec<Finding> {
    let Some(items) = value.as_array() else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for item in items {
        let Some(raw_file) = item.get("file").and_then(Value::as_str) else {
            continue;
        };
        let rule_owned = match item.get("code") {
            Some(Value::Number(n)) => n.as_u64().map(|id| format!("SC{id}")),
            Some(Value::String(s)) => {
                let t = s.trim();
                (!t.is_empty()).then(|| t.to_string())
            }
            _ => None,
        };
        let rule_id = rule_owned.as_deref();
        let file = normalize_path(raw_file, root);
        let line = item.get("line").and_then(parse_line_number);
        let severity = map_level_severity(item.get("level").and_then(Value::as_str));
        let message = item
            .get("message")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("ShellCheck finding")
            .to_string();

        let fix = item
            .pointer("/fix/replacements/0/replacement")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|rep| match rule_id {
                Some(id) => format!(
                    "Apply suggested replacement `{rep}` in `{file}` (see https://www.shellcheck.net/wiki/{id})."
                ),
                None => format!("Apply suggested replacement `{rep}` in `{file}`."),
            })
            .or_else(|| {
                rule_id.map(|id| {
                    format!("See https://www.shellcheck.net/wiki/{id} and update `{file}`.")
                })
            })
            .unwrap_or_else(|| default_fix(plugin_name, rule_id, &file));

        let code = format_rule_code(rule_id);
        out.push(Finding {
            code,
            check: check_name.to_string(),
            severity,
            language: language.map(str::to_string),
            file,
            line,
            symbol: rule_owned,
            message,
            fix,
            docs_url: None,
        });
    }

    out
}

fn parse_hadolint(
    value: &Value,
    plugin_name: &str,
    check_name: &str,
    language: Option<&str>,
    root: &Path,
) -> Vec<Finding> {
    let Some(items) = value.as_array() else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for item in items {
        let Some(raw_file) = item.get("file").and_then(Value::as_str) else {
            continue;
        };
        let rule_id = item
            .get("code")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let file = normalize_path(raw_file, root);
        let line = item.get("line").and_then(parse_line_number);
        let severity = map_level_severity(item.get("level").and_then(Value::as_str));
        let message = item
            .get("message")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Hadolint finding")
            .to_string();

        let fix = default_fix(plugin_name, rule_id, &file);
        out.push(Finding {
            code: format_rule_code(rule_id),
            check: check_name.to_string(),
            severity,
            language: language.map(str::to_string),
            file,
            line,
            symbol: rule_id.map(str::to_string),
            message,
            fix,
            docs_url: None,
        });
    }

    out
}

fn parse_sqruff(
    value: &Value,
    plugin_name: &str,
    check_name: &str,
    language: Option<&str>,
    root: &Path,
) -> Vec<Finding> {
    let Some(files) = value.get("files").and_then(Value::as_array) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for entry in files {
        let Some(raw_path) = entry
            .get("path")
            .or_else(|| entry.get("filepath"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        let file = normalize_path(raw_path, root);
        let Some(violations) = entry.get("violations").and_then(Value::as_array) else {
            continue;
        };

        for v in violations {
            let rule_id = v
                .get("code")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let line = v
                .get("line")
                .or_else(|| v.get("start_line_no"))
                .or_else(|| v.get("line_no"))
                .and_then(parse_line_number);
            let message = v
                .get("description")
                .or_else(|| v.get("message"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("SQL lint violation")
                .to_string();

            out.push(Finding {
                code: format_rule_code(rule_id),
                check: check_name.to_string(),
                severity: Severity::Error,
                language: language.map(str::to_string),
                file: file.clone(),
                line,
                symbol: rule_id.map(str::to_string),
                message,
                fix: default_fix(plugin_name, rule_id, &file),
                docs_url: None,
            });
        }
    }

    out
}

fn infer_format_from_meta(plugin_name: &str, command: &str) -> PluginFormat {
    if let Some(p) = resolve_preset(plugin_name)
        && p.format != PluginFormat::Auto
    {
        return p.format;
    }

    let base = command
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(command);
    let stem = base
        .rsplit_once('.')
        .map(|(stem, ext)| {
            if matches!(ext.to_ascii_lowercase().as_str(), "exe" | "cmd" | "bat") {
                stem
            } else {
                base
            }
        })
        .unwrap_or(base);

    if let Some(p) = resolve_preset(stem)
        && p.format != PluginFormat::Auto
    {
        return p.format;
    }

    PluginFormat::Auto
}

fn format_rule_code(rule_id: Option<&str>) -> String {
    match rule_id {
        Some(id) if !id.is_empty() => format!("KEEN_PLUGIN_{id}"),
        _ => "KEEN_PLUGIN".to_string(),
    }
}

fn default_fix(plugin_name: &str, rule_id: Option<&str>, file: &str) -> String {
    match rule_id {
        Some(id) => format!(
            "Update `{file}` to satisfy `{plugin_name}` rule `{id}` and re-run `keenrule check`."
        ),
        None => format!("Resolve the issue reported by `{plugin_name}` in `{file}` and re-run `keenrule check`."),
    }
}

fn map_level_severity(level: Option<&str>) -> Severity {
    match level.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("error") => Severity::Error,
        _ => Severity::Warning,
    }
}

fn parse_line_number(v: &Value) -> Option<usize> {
    v.as_u64()
        .and_then(|n| usize::try_from(n).ok())
        .filter(|&n| n > 0)
}

fn normalize_path(raw: &str, root: &Path) -> String {
    let trimmed = raw.trim();
    let without_uri = strip_file_uri(trimmed);
    let mut path = without_uri.replace('\\', "/");

    let root_raw = root.to_string_lossy().replace('\\', "/");
    path = strip_root_prefix(&path, &root_raw);
    if path.starts_with('/')
        && let Ok(canon) = std::fs::canonicalize(root)
    {
        let canon_str = canon.to_string_lossy().replace('\\', "/");
        path = strip_root_prefix(&path, &canon_str);
    }

    while let Some(rest) = path.strip_prefix("./") {
        path = rest.to_string();
    }

    if path.is_empty() {
        ".".to_string()
    } else {
        path
    }
}

fn strip_file_uri(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    let Some(rest) = lower.starts_with("file://").then(|| &raw[7..]) else {
        return raw.to_string();
    };

    let without_host = rest
        .strip_prefix("localhost")
        .filter(|s| s.starts_with('/'))
        .unwrap_or(rest);
    let decoded = percent_decode(without_host);

    // Strip leading slash before Windows drive letter (e.g. file:///C:/repo/a.rs -> C:/repo/a.rs).
    let bytes = decoded.as_bytes();
    if bytes.len() >= 3 && bytes[0] == b'/' && bytes[1].is_ascii_alphabetic() && bytes[2] == b':' {
        decoded[1..].to_string()
    } else {
        decoded
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn strip_root_prefix(path: &str, root: &str) -> String {
    let root_trimmed = root.trim_end_matches('/');
    if root_trimmed.is_empty() || root_trimmed == "." {
        return path.to_string();
    }
    if path == root_trimmed {
        return ".".to_string();
    }
    if let Some(rest) = path.strip_prefix(root_trimmed)
        && let Some(rel) = rest.strip_prefix('/')
    {
        return rel.to_string();
    }
    path.to_string()
}

fn truncate_snippet(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_lookup_and_format_parsing() {
        let presets = builtin_presets();
        let names: Vec<&str> = presets.iter().map(|p| p.name).collect();
        for expected in [
            "ruff",
            "oxlint",
            "shellcheck",
            "hadolint",
            "trivy",
            "zizmor",
            "sqruff",
            "knip",
            "jscpd",
        ] {
            assert!(names.contains(&expected), "missing preset {expected}");
        }

        let ruff = resolve_preset("RUFF").unwrap();
        assert_eq!(ruff.command, "ruff");
        assert_eq!(ruff.format, PluginFormat::Ruff);
        assert_eq!(ruff.languages, &["python"]);

        let trivy = resolve_preset("trivy").unwrap();
        assert_eq!(trivy.format, PluginFormat::Sarif);
        assert!(trivy.args.contains(&"sarif"));

        let checkov = resolve_preset("checkov").unwrap();
        assert_eq!(checkov.format, PluginFormat::Sarif);
        assert!(checkov.languages.is_empty());
        let resolved_checkov = ResolvedPlugin::from_config(&ExternalPlugin {
            name: "checkov".into(),
            command: String::new(),
            args: Vec::new(),
            languages: Vec::new(),
        });
        assert!(resolved_checkov.matches_languages(&BTreeSet::new()));

        let knip = resolve_preset("knip").unwrap();
        assert_eq!(knip.format, PluginFormat::Sarif);
        assert!(knip.args.contains(&"sarif"));

        let golangci = resolve_preset("golangci-lint").unwrap();
        assert_eq!(golangci.format, PluginFormat::Sarif);
        assert!(golangci.args.contains(&"--output.sarif.path=stdout"));
        assert!(golangci.args.contains(&"--show-stats=false"));
        assert!(!golangci.args.contains(&"--out-format"));

        let jscpd = resolve_preset("jscpd").unwrap();
        assert_eq!(jscpd.format, PluginFormat::Sarif);
        assert!(jscpd.args.contains(&"sarif"));
        assert!(jscpd.args.contains(&OUTPUT_DIR_PLACEHOLDER));
        assert!(!jscpd.args.contains(&".keenrule"));
        assert_eq!(jscpd.temp_output_file, Some("jscpd-report.sarif"));

        assert!(resolve_preset("nonexistent").is_none());

        assert_eq!(parse_format("SARIF"), PluginFormat::Sarif);
        assert_eq!(parse_format(" ruff "), PluginFormat::Ruff);
        assert_eq!(parse_format("oxlint"), PluginFormat::Oxlint);
        assert_eq!(parse_format("shellcheck"), PluginFormat::Shellcheck);
        assert_eq!(parse_format("hadolint"), PluginFormat::Hadolint);
        assert_eq!(parse_format("generic"), PluginFormat::Generic);
        assert_eq!(parse_format("unknown"), PluginFormat::Auto);
    }

    #[test]
    fn parses_sarif_trivy_and_zizmor_output() {
        let root = Path::new("/workspace/repo");
        let sarif = r#"{
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Trivy",
                            "rules": [
                                {
                                    "id": "CVE-2024-1234",
                                    "shortDescription": { "text": "Vulnerable dependency" },
                                    "help": { "text": "Upgrade openssl to 3.0.14 or later." },
                                    "helpUri": "https://avd.aquasec.com/nvd/cve-2024-1234",
                                    "defaultConfiguration": { "level": "error" }
                                },
                                {
                                    "id": "unpinned-uses",
                                    "shortDescription": { "text": "Action reference is not pinned" },
                                    "helpUri": "https://docs.zizmor.sh/audits/#unpinned-uses"
                                }
                            ]
                        }
                    },
                    "results": [
                        {
                            "ruleId": "CVE-2024-1234",
                            "message": { "text": "openssl 3.0.10 has a critical flaw." },
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": { "uri": "file:///workspace/repo/Cargo%20Lock/Cargo.lock" },
                                        "region": { "startLine": 42 }
                                    }
                                }
                            ]
                        },
                        {
                            "ruleId": "unpinned-uses",
                            "level": "warning",
                            "message": { "text": "uses: actions/checkout@v4 is not pinned to a SHA." },
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": { "uri": ".github/workflows/ci.yml" },
                                        "region": { "startLine": 11 }
                                    }
                                }
                            ],
                            "fixes": [
                                { "description": { "text": "Pin actions/checkout to a full commit SHA." } }
                            ]
                        }
                    ]
                }
            ]
        }"#;

        let findings = parse_plugin_output("trivy", PluginFormat::Auto, None, root, sarif);
        assert_eq!(findings.len(), 2);

        assert_eq!(findings[0].code, "KEEN_PLUGIN_CVE-2024-1234");
        assert_eq!(findings[0].check, "plugin:trivy");
        assert_eq!(findings[0].severity, Severity::Error);
        assert_eq!(findings[0].file, "Cargo Lock/Cargo.lock");
        assert_eq!(findings[0].line, Some(42));
        assert_eq!(findings[0].symbol.as_deref(), Some("CVE-2024-1234"));
        assert!(findings[0].fix.contains("Upgrade openssl"));

        assert_eq!(findings[1].code, "KEEN_PLUGIN_unpinned-uses");
        assert_eq!(findings[1].severity, Severity::Warning);
        assert_eq!(findings[1].file, ".github/workflows/ci.yml");
        assert_eq!(findings[1].line, Some(11));
        assert_eq!(
            findings[1].fix,
            "Pin actions/checkout to a full commit SHA."
        );
    }

    #[test]
    fn parses_knip_and_jscpd_sarif_output() {
        let root = Path::new("/workspace/repo");
        let knip = r#"{
            "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": { "name": "knip", "rules": [{ "id": "knip/exports" }] } },
                "results": [{
                    "ruleId": "knip/exports",
                    "level": "error",
                    "message": { "text": "Unused export: unusedExport" },
                    "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/used.ts" }, "region": { "startLine": 2 } } }]
                }]
            }]
        }"#;
        let knip_findings =
            parse_plugin_output("knip", PluginFormat::Sarif, Some("typescript"), root, knip);
        assert_eq!(knip_findings.len(), 1);
        assert_eq!(knip_findings[0].file, "src/used.ts");
        assert_eq!(knip_findings[0].line, Some(2));
        assert_eq!(knip_findings[0].code, "KEEN_PLUGIN_knip/exports");

        let jscpd = r#"{
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": { "name": "jscpd" } },
                "results": [{
                    "ruleId": "jscpd/duplicate-code",
                    "level": "warning",
                    "message": { "text": "Duplicated code block (44 tokens), duplicated at [src/dup_b.ts:1](0)" },
                    "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/dup_a.ts" }, "region": { "startLine": 1 } } }]
                }]
            }]
        }"#;
        let jscpd_findings = parse_plugin_output("jscpd", PluginFormat::Sarif, None, root, jscpd);
        assert_eq!(jscpd_findings.len(), 1);
        assert_eq!(jscpd_findings[0].file, "src/dup_a.ts");
        assert_eq!(jscpd_findings[0].line, Some(1));
        assert_eq!(jscpd_findings[0].severity, Severity::Warning);
        assert!(jscpd_findings[0].message.contains("Duplicated code block"));
    }

    #[test]
    fn parses_ruff_json_output() {
        let root = Path::new("/repo");
        let stdout = r#"[
            {
                "code": "F401",
                "filename": "/repo/./src/app.py",
                "location": { "row": 3, "column": 8 },
                "message": "`os` imported but unused",
                "fix": { "message": "Remove unused import: `os`" },
                "url": "https://docs.astral.sh/ruff/rules/unused-import"
            }
        ]"#;

        let findings =
            parse_plugin_output("ruff", PluginFormat::Auto, Some("python"), root, stdout);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "KEEN_PLUGIN_F401");
        assert_eq!(findings[0].check, "plugin:ruff");
        assert_eq!(findings[0].severity, Severity::Error);
        assert_eq!(findings[0].language.as_deref(), Some("python"));
        assert_eq!(findings[0].file, "src/app.py");
        assert_eq!(findings[0].line, Some(3));
        assert_eq!(findings[0].symbol.as_deref(), Some("F401"));
        assert!(findings[0].fix.contains("Remove unused import"));
    }

    #[test]
    fn parses_oxlint_json_output() {
        let root = Path::new("/repo");
        let stdout = r#"{
            "diagnostics": [
                {
                    "message": "Variable 'x' is declared but never used.",
                    "code": "eslint(no-unused-vars)",
                    "severity": "warning",
                    "help": "Consider removing this declaration.",
                    "filename": "./src\\index.ts",
                    "labels": [
                        { "span": { "line": 7, "column": 7 } }
                    ]
                }
            ]
        }"#;

        let findings =
            parse_plugin_output("oxlint", PluginFormat::Auto, Some("typescript"), root, stdout);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "KEEN_PLUGIN_eslint(no-unused-vars)");
        assert_eq!(findings[0].check, "plugin:oxlint");
        assert_eq!(findings[0].severity, Severity::Warning);
        assert_eq!(findings[0].file, "src/index.ts");
        assert_eq!(findings[0].line, Some(7));
        assert_eq!(findings[0].symbol.as_deref(), Some("eslint(no-unused-vars)"));
        assert_eq!(findings[0].fix, "Consider removing this declaration.");
    }

    #[test]
    fn parses_shellcheck_json_output() {
        let root = Path::new("/repo");
        let stdout = r#"[
            {
                "file": "./scripts/deploy.sh",
                "line": 12,
                "column": 6,
                "level": "warning",
                "code": 2086,
                "message": "Double quote to prevent globbing and word splitting.",
                "fix": {
                    "replacements": [
                        { "replacement": "\"$target\"" }
                    ]
                }
            }
        ]"#;

        let findings =
            parse_plugin_output("shellcheck", PluginFormat::Auto, Some("bash"), root, stdout);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "KEEN_PLUGIN_SC2086");
        assert_eq!(findings[0].check, "plugin:shellcheck");
        assert_eq!(findings[0].severity, Severity::Warning);
        assert_eq!(findings[0].file, "scripts/deploy.sh");
        assert_eq!(findings[0].line, Some(12));
        assert_eq!(findings[0].symbol.as_deref(), Some("SC2086"));
        assert!(findings[0].fix.contains("\"$target\""));
    }

    #[test]
    fn parses_hadolint_json_output() {
        let root = Path::new("/repo");
        let stdout = r#"[
            {
                "code": "DL3008",
                "column": 1,
                "file": "/repo/Dockerfile",
                "level": "error",
                "line": 5,
                "message": "Pin versions in apt get install."
            }
        ]"#;

        let findings = parse_plugin_output("hadolint", PluginFormat::Auto, None, root, stdout);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "KEEN_PLUGIN_DL3008");
        assert_eq!(findings[0].check, "plugin:hadolint");
        assert_eq!(findings[0].severity, Severity::Error);
        assert_eq!(findings[0].file, "Dockerfile");
        assert_eq!(findings[0].line, Some(5));
        assert_eq!(findings[0].symbol.as_deref(), Some("DL3008"));
        assert!(findings[0].fix.contains("DL3008"));
    }

    #[test]
    fn parses_sqruff_and_handles_malformed_json() {
        let root = Path::new("/repo");
        let sqruff_stdout = r#"{
            "files": [
                {
                    "path": "./migrations/001.sql",
                    "violations": [
                        {
                            "code": "LT12",
                            "description": "Files must end with a single trailing newline.",
                            "line": 1,
                            "position": 20
                        }
                    ]
                }
            ]
        }"#;

        let findings =
            parse_plugin_output("sqruff", PluginFormat::Auto, Some("sql"), root, sqruff_stdout);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "KEEN_PLUGIN_LT12");
        assert_eq!(findings[0].file, "migrations/001.sql");
        assert_eq!(findings[0].line, Some(1));

        let bad = parse_plugin_output("ruff", PluginFormat::Ruff, Some("python"), root, "{not json");
        assert!(bad.is_empty());
    }

    #[test]
    fn generic_fallback_and_parallel_deterministic_order() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let detected: BTreeSet<String> = ["python".to_string()].into_iter().collect();

        let plugins = vec![
            ExternalPlugin {
                name: "first-fail".into(),
                command: "sh".into(),
                args: vec!["-c".into(), "echo 'boom plain stderr' >&2; exit 2".into()],
                languages: vec!["python".into()],
            },
            ExternalPlugin {
                name: "skip-go".into(),
                command: "sh".into(),
                args: vec!["-c".into(), "exit 1".into()],
                languages: vec!["go".into()],
            },
            ExternalPlugin {
                name: "second-ruff".into(),
                command: "sh".into(),
                args: vec![
                    "-c".into(),
                    r#"printf '[{"code":"E501","filename":"a.py","location":{"row":1},"message":"line too long"}]'; exit 1"#.into(),
                ],
                languages: vec!["python".into()],
            },
        ];

        let mut checks_run = Vec::new();
        let mut findings = Vec::new();
        run_plugins(&root, &plugins, &detected, &mut checks_run, &mut findings);

        assert_eq!(checks_run, vec!["plugin:first-fail", "plugin:second-ruff"]);
        assert_eq!(findings.len(), 2);

        assert_eq!(findings[0].code, "KEEN_PLUGIN");
        assert_eq!(findings[0].check, "plugin:first-fail");
        assert_eq!(findings[0].severity, Severity::Error);
        assert!(findings[0].message.contains("exited with code 2"));
        assert!(findings[0].message.contains("boom plain stderr"));

        assert_eq!(findings[1].code, "KEEN_PLUGIN_E501");
        assert_eq!(findings[1].check, "plugin:second-ruff");
        assert_eq!(findings[1].file, "a.py");
        assert_eq!(findings[1].line, Some(1));
    }

    #[test]
    fn strip_file_uri_handles_windows_and_percent_encoding() {
        let root = Path::new("C:\\work\\repo");
        assert_eq!(
            normalize_path("file:///C:/work/repo/src/my%20file.rs", root),
            "src/my file.rs"
        );
    }

    #[test]
    fn jscpd_preset_resolves_temp_output_file_and_never_creates_dot_keenrule() {
        let resolved = ResolvedPlugin::from_config(&ExternalPlugin {
            name: "jscpd".into(),
            command: String::new(),
            args: Vec::new(),
            languages: Vec::new(),
        });
        assert_eq!(resolved.temp_output_file, Some("jscpd-report.sarif"));
        assert!(resolved.args.iter().any(|a| a == OUTPUT_DIR_PLACEHOLDER));
        assert!(!resolved.args.iter().any(|a| a == ".keenrule"));

        let root_guard = TempDirGuard::create().expect("create test root");
        let missing = ResolvedPlugin {
            command: "keenrule-nonexistent-jscpd-binary-xyz".into(),
            ..resolved
        };
        let findings = execute_plugin(&root_guard.0, &missing);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "KEEN_PLUGIN");
        assert!(
            findings[0].fix.contains("Install `keenrule-nonexistent-jscpd-binary-xyz` on PATH")
                && findings[0].fix.contains("do not remove `[[plugins]]`"),
            "{}",
            findings[0].fix
        );
        assert!(!root_guard.0.join(".keenrule").exists());
    }

    #[cfg(unix)]
    #[test]
    fn temp_output_file_reads_report_cleans_up_and_ignores_stale_dot_keenrule() {
        let root_guard = TempDirGuard::create().expect("create test root");
        let stale_dir = root_guard.0.join(".keenrule");
        std::fs::create_dir_all(&stale_dir).expect("create stale .keenrule");
        std::fs::write(
            stale_dir.join("jscpd-report.sarif"),
            r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"jscpd"}},"results":[{"ruleId":"jscpd/duplicate-code","level":"warning","message":{"text":"Stale report"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"stale/file.ts"},"region":{"startLine":99}}}]}]}]}"#,
        )
        .expect("write stale sarif");

        let make_plugin = |script: &str| ResolvedPlugin {
            name: "jscpd".into(),
            command: "sh".into(),
            args: vec![
                "-c".into(),
                script.into(),
                "_".into(),
                OUTPUT_DIR_PLACEHOLDER.into(),
            ],
            languages: Vec::new(),
            format: PluginFormat::Sarif,
            temp_output_file: Some("jscpd-report.sarif"),
        };

        let ok_plugin = make_plugin(
            r#"printf '%s' "$1" > seen_dir.txt; printf '%s' '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"jscpd"}},"results":[{"ruleId":"jscpd/duplicate-code","level":"warning","message":{"text":"Duplicated block"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/dup.ts"},"region":{"startLine":5}}}]}]}]}' > "$1/jscpd-report.sarif""#,
        );

        let findings = execute_plugin(&root_guard.0, &ok_plugin);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].code, "KEEN_PLUGIN_jscpd/duplicate-code");
        assert_eq!(findings[0].file, "src/dup.ts");
        assert_eq!(findings[0].line, Some(5));

        let seen_dir = std::fs::read_to_string(root_guard.0.join("seen_dir.txt")).unwrap();
        assert!(!seen_dir.is_empty());
        assert!(
            !Path::new(&seen_dir).exists(),
            "temp dir must be deleted on return: {seen_dir}"
        );

        let empty_ok = make_plugin(
            r#"printf '%s' '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"jscpd"}},"results":[]}]}' > "$1/jscpd-report.sarif""#,
        );
        assert!(execute_plugin(&root_guard.0, &empty_ok).is_empty());

        let failing_plugin = make_plugin("echo 'jscpd crashed' >&2; exit 2");
        let err_findings = execute_plugin(&root_guard.0, &failing_plugin);
        assert_eq!(err_findings.len(), 1, "{err_findings:?}");
        assert_eq!(err_findings[0].code, "KEEN_PLUGIN");
        assert_eq!(err_findings[0].severity, Severity::Error);
        assert!(err_findings[0].message.contains("exited with code 2"));
        assert_ne!(err_findings[0].file, "stale/file.ts");
    }

    #[test]
    fn truncation_notice_references_configured_plugin_command() {
        let items: Vec<String> = (1..=205)
            .map(|i| {
                format!(
                    r#"{{"code":"F401","message":"unused {i}","filename":"a.py","location":{{"row":{i}}}}}"#
                )
            })
            .collect();
        let stdout = format!("[{}]", items.join(","));
        let findings =
            parse_plugin_output("wiz", PluginFormat::Ruff, Some("python"), Path::new("."), &stdout);
        assert_eq!(findings.len(), MAX_FINDINGS_PER_PLUGIN);
        let notice = findings.last().unwrap();
        assert_eq!(notice.code, "KEEN_PLUGIN");
        assert_eq!(
            notice.fix,
            "Run the configured plugin command directly after fixing the reported items to inspect remaining findings."
        );
    }
}
