use crate::report::{Finding, Severity};
use regex::Regex;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;
use std::sync::OnceLock;

struct SecretRule {
    name: &'static str,
    label: &'static str,
    regex: Regex,
    trailing_token_boundary: bool,
}

const PLACEHOLDERS: &[&str] = &[
    "example",
    "dummy",
    "changeme",
    "placeholder",
    "your_",
    "your-",
    "localhost",
    "127.0.0.1",
    "test_",
    "test-",
    "-test",
    "postgres:postgres@",
    "xxxx",
    "000000",
    "fake",
    "mock",
    "stub",
    "fixture",
    "sample",
];

fn secret_rules() -> &'static [SecretRule] {
    static RULES: OnceLock<Vec<SecretRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let defs: &[(&str, &str, &str, bool)] = &[
            (
                "aws-access-key",
                "AWS Access Key ID",
                r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
                false,
            ),
            (
                "github-token",
                "GitHub Token",
                r"\b(?:gh[opsu]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b",
                false,
            ),
            (
                "gitlab-token",
                "GitLab Token",
                r"\bglpat-[A-Za-z0-9_-]{20,}",
                true,
            ),
            (
                "npm-token",
                "npm Token",
                r"\bnpm_[A-Za-z0-9]{30,}\b",
                false,
            ),
            (
                "huggingface-token",
                "HuggingFace Token",
                r"\bhf_[A-Za-z0-9]{30,}\b",
                false,
            ),
            (
                "api-secret-key",
                "API secret key",
                r"\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,}|sk-or-v1-[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{20,}|rk_live_[A-Za-z0-9]{20,})",
                true,
            ),
            (
                "openai-legacy-key",
                "OpenAI API key",
                r"\bsk-[A-Za-z0-9]{32,}\b",
                false,
            ),
            (
                "xai-api-key",
                "xAI API key",
                r"\bxai-[A-Za-z0-9]{20,}\b",
                false,
            ),
            (
                "groq-api-key",
                "Groq API key",
                r"\bgsk_[A-Za-z0-9]{20,}\b",
                false,
            ),
            (
                "linear-api-key",
                "Linear API key",
                r"\blin_api_[A-Za-z0-9]{20,}\b",
                false,
            ),
            (
                "sendgrid-api-key",
                "SendGrid API key",
                r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}",
                true,
            ),
            (
                "resend-api-key",
                "Resend API key",
                r"\bre_[A-Za-z0-9_]{24,}",
                true,
            ),
            (
                "supabase-secret-key",
                "Supabase secret key",
                r"\bsb_secret_[A-Za-z0-9_-]{16,}",
                true,
            ),
            (
                "slack-token",
                "Slack Token",
                r"\bxox[baprs]-[0-9A-Za-z-]{10,}",
                true,
            ),
            (
                "google-api-key",
                "Google API Key",
                r"\bAIza[0-9A-Za-z_-]{35}",
                true,
            ),
            (
                "private-key",
                "Private Key",
                r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----",
                false,
            ),
            (
                "database-url",
                "Database connection string",
                r#"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?)://[^:\s/]*:[^@\s/]{6,}@[^\s/"'`(),;]+"#,
                false,
            ),
            (
                "hardcoded-secret",
                "secret",
                r#"(?i)\b[A-Za-z0-9_]*(?:api_?key|secret_?key|private_?key|auth_?token|access_?token|db_?password|service_?role(?:_?key)?|supabase_?secret(?:_?key)?)["']?\s*[:=]\s*["'][A-Za-z0-9_\-/+=]{16,}["']"#,
                false,
            ),
        ];

        defs.iter()
            .map(|(name, label, pattern, trailing_token_boundary)| SecretRule {
                name,
                label,
                regex: Regex::new(pattern).expect("built-in secret regex must compile"),
                trailing_token_boundary: *trailing_token_boundary,
            })
            .collect()
    })
}

fn dotenv_secret_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)^\s*(?:export\s+)?[A-Za-z0-9_]*(?:api_?key|secret_?key|private_?key|auth_?token|access_?token|db_?password|service_?role(?:_?key)?|supabase_?secret(?:_?key)?)\s*=\s*["']?(?P<val>[A-Za-z0-9_\-/+=!@%^&*]{16,})["']?\s*(?:#.*)?$"#,
        )
        .expect("dotenv secret regex must compile")
    })
}

fn has_token_boundary_after(line: &str, end: usize) -> bool {
    line.as_bytes()
        .get(end)
        .is_none_or(|&b| !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
}

fn is_ternary_branch(line: &str, match_start: usize, matched: &str) -> bool {
    let before = &line[..match_start];
    let Some(open_quote) = before.as_bytes().last().copied() else {
        return false;
    };
    if !matches!(open_quote, b'\'' | b'"') {
        return false;
    }
    let sep = matched.find([':', '=']).map(|i| matched.as_bytes()[i]);
    if sep != Some(b':') {
        return false;
    }
    before[..before.len() - 1].trim_end().ends_with('?')
}

pub(crate) fn has_placeholder(matched: &str) -> bool {
    let body = matched
        .strip_prefix("sk_live_")
        .or_else(|| matched.strip_prefix("rk_live_"))
        .unwrap_or(matched);
    let lower = body.to_ascii_lowercase();
    PLACEHOLDERS.iter().any(|p| lower.contains(p))
}

fn jwt_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
            .expect("jwt regex must compile")
    })
}

fn decode_b64url(input: &str) -> Option<Vec<u8>> {
    let mut padded = input.replace('-', "+").replace('_', "/");
    while !padded.len().is_multiple_of(4) {
        padded.push('=');
    }
    decode_b64(&padded)
}

fn decode_b64(input: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let pad = chunk.iter().filter(|&&c| c == b'=').count();
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let c = if chunk[2] == b'=' { 0 } else { val(chunk[2])? };
        let d = if chunk[3] == b'=' { 0 } else { val(chunk[3])? };
        out.push((a << 2) | (b >> 4));
        if pad < 2 {
            out.push((b << 4) | (c >> 2));
        }
        if pad < 1 {
            out.push((c << 6) | d);
        }
    }
    Some(out)
}

/// Decode a JWT payload and strip ASCII/Unicode whitespace for compact matching.
fn jwt_payload_json(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    let bytes = decode_b64url(payload)?;
    let text = std::str::from_utf8(&bytes).ok()?;
    Some(text.chars().filter(|c| !c.is_whitespace()).collect())
}

/// Privileged JWTs (`service_role` / `supabase_admin`) are secrets. Anon and
/// authenticated user tokens are intentionally public or session-scoped.
fn jwt_is_privileged_secret(token: &str) -> bool {
    let Some(compact) = jwt_payload_json(token) else {
        return false;
    };
    if compact.contains("supabase-demo") {
        return false;
    }
    compact.contains("\"role\":\"service_role\"")
        || compact.contains("\"role\":\"supabase_admin\"")
}

fn is_demo_supabase_secret(value: &str) -> bool {
    value
        .strip_prefix("sb_secret_")
        .is_some_and(|rest| rest.chars().all(|c| c.is_ascii_digit()))
}

/// Intentionally public client keys that must never be reported as secrets.
pub fn is_public_client_key(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.contains("sb_publishable_")
        || lower.contains("supabase_anon")
        || (value.contains("eyJ")
            && value
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.'))
                .any(|part| {
                    part.starts_with("eyJ")
                        && jwt_payload_role(part)
                            .is_some_and(|r| r == "anon" || r == "authenticated")
                }))
}

fn jwt_payload_role(token: &str) -> Option<&'static str> {
    let compact = jwt_payload_json(token)?;
    ["service_role", "supabase_admin", "authenticated", "anon"]
        .into_iter()
        .find(|role| compact.contains(&format!("\"role\":\"{role}\"")))
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_bounded_ignore_token(body: &str) -> bool {
    const TOKEN: &str = "keenrule:ignore";
    let bytes = body.as_bytes();
    let mut start = 0;
    while let Some(pos) = body[start..].find(TOKEN) {
        let abs = start + pos;
        let before_ok = abs == 0 || !is_ident_byte(bytes[abs - 1]);
        let after = abs + TOKEN.len();
        let after_ok = after == bytes.len() || !is_ident_byte(bytes[after]);
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn is_rust_lifetime_quote(bytes: &[u8], i: usize) -> bool {
    if i == 0 || !matches!(bytes[i - 1], b'&' | b'<') {
        return false;
    }
    let mut j = i + 1;
    if j >= bytes.len() || !(bytes[j].is_ascii_alphabetic() || bytes[j] == b'_') {
        return false;
    }
    while j < bytes.len() && is_ident_byte(bytes[j]) {
        j += 1;
    }
    bytes.get(j) != Some(&b'\'')
}

fn has_closing_single_quote(bytes: &[u8], start: usize) -> bool {
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'\'' => return true,
            _ => i += 1,
        }
    }
    false
}

/// True when `line` contains a token-bounded inline ignore directive inside a real comment
/// (`//`, `#`, `--`, or `/* ... */`), ignoring string literals and URL schemes like `postgres://`.
pub fn has_inline_ignore(line: &str) -> bool {
    if !line.contains("keenrule:ignore") {
        return false;
    }
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }

        match b {
            b'"' | b'`' => {
                quote = Some(b);
                i += 1;
            }
            b'\'' => {
                if !is_rust_lifetime_quote(bytes, i) && has_closing_single_quote(bytes, i + 1) {
                    quote = Some(b'\'');
                }
                i += 1;
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                if i > 0 && bytes[i - 1] == b':' {
                    // URL scheme (`postgres://`, `https://`, `file:///`) is not a comment.
                    while i < bytes.len() && bytes[i] == b'/' {
                        i += 1;
                    }
                } else {
                    return contains_bounded_ignore_token(&line[i + 2..]);
                }
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                if let Some(rel_end) = line[i + 2..].find("*/") {
                    let body = &line[i + 2..i + 2 + rel_end];
                    if contains_bounded_ignore_token(body) {
                        return true;
                    }
                    i = i + 2 + rel_end + 2;
                } else {
                    return contains_bounded_ignore_token(&line[i + 2..]);
                }
            }
            b'#' => {
                let is_rust_attr = bytes.get(i + 1) == Some(&b'[')
                    || (bytes.get(i + 1) == Some(&b'!') && bytes.get(i + 2) == Some(&b'['));
                if is_rust_attr {
                    i += 1;
                } else {
                    return contains_bounded_ignore_token(&line[i + 1..]);
                }
            }
            b'-' if i + 1 < bytes.len()
                && bytes[i + 1] == b'-'
                && (i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b';')
                && bytes.get(i + 2).is_some_and(|&next| {
                    next.is_ascii_whitespace() || line[i + 2..].starts_with("keenrule:ignore")
                }) =>
            {
                return contains_bounded_ignore_token(&line[i + 2..]);
            }
            _ => {
                i += 1;
            }
        }
    }

    false
}

/// Agent settings, MCP configs, and committed chat/transcript logs that often
/// hold pasted credentials even when the parent directory is otherwise ignored.
pub fn is_agent_secret_path(rel_path: &str) -> bool {
    let p = rel_path.replace('\\', "/");
    let lower = p.to_ascii_lowercase();
    let lower = lower.trim_start_matches("./");
    if lower.split('/').any(|seg| {
        matches!(
            seg,
            "node_modules"
                | "vendor"
                | "target"
                | ".git"
                | "dist"
                | "build"
                | "out"
                | ".next"
                | ".nuxt"
                | ".venv"
                | "venv"
                | "__pycache__"
        )
    }) {
        return false;
    }
    let base = lower.rsplit('/').next().unwrap_or(lower);
    if matches!(
        base,
        "mcp.json" | ".mcp.json" | "mcp_config.json" | "claude_desktop_config.json"
    ) {
        return true;
    }
    let in_vscode = lower.starts_with(".vscode/") || lower.contains("/.vscode/");
    if in_vscode
        && (base == "settings.json"
            || base == "mcp.json"
            || base == ".env"
            || base.starts_with(".env."))
    {
        return true;
    }
    let agent_dir = lower.starts_with(".cursor/")
        || lower.starts_with(".claude/")
        || lower.starts_with(".codex/")
        || lower.starts_with(".gemini/")
        || lower.starts_with(".grok/")
        || lower.starts_with(".agents/")
        || lower.starts_with(".github/copilot")
        || lower.contains("/.cursor/")
        || lower.contains("/.claude/")
        || lower.contains("/.codex/")
        || lower.contains("/.gemini/")
        || lower.contains("/.grok/")
        || lower.contains("/.agents/");
    if agent_dir
        && (base == ".env"
            || base.starts_with(".env.")
            || base.ends_with(".json")
            || base.ends_with(".jsonl")
            || base.ends_with(".toml")
            || base.ends_with(".yml")
            || base.ends_with(".yaml")
            || base.ends_with(".sh")
            || base.ends_with(".md")
            || base.ends_with(".mdc")
            || base.ends_with(".txt"))
    {
        return true;
    }
    (base.ends_with(".jsonl") || base.ends_with(".log"))
        && (lower.contains("transcript")
            || lower.contains("chat")
            || lower.contains("agent")
            || lower.contains("composer"))
}

fn redact(raw: &str) -> String {
    if raw.chars().count() < 8 {
        return "****".to_string();
    }
    let prefix: String = raw.chars().take(4).collect();
    format!("{prefix}****")
}

fn is_example_or_template_path(rel_path: &str) -> bool {
    let base = rel_path
        .replace('\\', "/")
        .rsplit('/')
        .next()
        .unwrap_or(rel_path)
        .to_ascii_lowercase();
    base.ends_with(".example")
        || base.ends_with(".sample")
        || base.ends_with(".template")
        || base.contains(".env.example")
        || base.contains(".env.sample")
}

fn is_placeholder_database_url(matched: &str) -> bool {
    let lower = matched.to_ascii_lowercase();
    matched.contains("${")
        || matched.contains('<')
        || matched.contains('>')
        || lower.contains("...")
        || lower.contains("username")
        || lower.contains("password")
        || lower.contains(":user@")
        || lower.contains("://user:")
        || lower.contains("@host:")
        || lower.contains("@host/")
        || lower.contains("@hostname:")
        || lower.contains("@hostname/")
        || lower.contains(":port/")
        || lower.contains("__user__")
        || lower.contains("__host__")
        || lower.contains("__password__")
}

fn is_placeholder_private_key_line(line: &str) -> bool {
    line.contains("...")
        || line.contains("toMatch")
        || line.contains("toContain")
        || line.contains("regex")
}

fn is_dotenv_path(rel_path: &str) -> bool {
    let base = rel_path
        .replace('\\', "/")
        .rsplit('/')
        .next()
        .unwrap_or(rel_path)
        .to_ascii_lowercase();
    base == ".env" || base.starts_with(".env.")
}

/// True when `rel_path` is a Terraform/OpenTofu state file (`*.tfstate`,
/// `*.tfstate.backup`, or `*.tfstate.<suffix>`), excluding `.example`/`.sample`/`.template`.
pub fn is_terraform_state_path(rel_path: &str) -> bool {
    let base = rel_path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(rel_path)
        .to_ascii_lowercase();
    if base.ends_with(".example") || base.ends_with(".sample") || base.ends_with(".template") {
        return false;
    }
    base.ends_with(".tfstate") || base.contains(".tfstate.")
}

/// True when `rel_path` is a test or fixture file rather than production code.
/// `.env` and Terraform state files are never treated as test fixtures even inside test directories.
pub fn is_test_fixture_path(rel_path: &str) -> bool {
    if is_dotenv_path(rel_path) || is_terraform_state_path(rel_path) {
        return false;
    }
    let p = rel_path.replace('\\', "/").to_ascii_lowercase();
    let p = p.trim_start_matches("./");
    let base = p.rsplit('/').next().unwrap_or(p);
    let stem = base.rsplit_once('.').map_or(base, |(s, _)| s);
    if p.contains(".test.")
        || p.contains(".spec.")
        || p.contains(".stories.")
        || base.ends_with(".tftest.hcl")
        || base.ends_with(".tftest.json")
        || stem.ends_with("_test")
        || base.starts_with("test_")
    {
        return true;
    }
    let is_go = base.ends_with(".go");
    p.rsplit_once('/').is_some_and(|(parent, _)| {
        parent.split('/').any(|seg| {
            matches!(
                seg,
                "__tests__"
                    | "tests"
                    | "test"
                    | "fixtures"
                    | "fixture"
                    | "testdata"
                    | "e2e"
                    | "playwright"
                    | "cypress"
                    | "stories"
                    | "testutil"
                    | "testutils"
                    | "testhelper"
                    | "testhelpers"
            ) || seg.ends_with("_test")
                || seg.ends_with("-test")
                || (is_go
                    && seg.len() > 4
                    && seg.ends_with("test")
                    && !matches!(
                        seg,
                        "latest"
                            | "contest"
                            | "attest"
                            | "protest"
                            | "fastest"
                            | "greatest"
                            | "shortest"
                            | "smartest"
                            | "brightest"
                            | "darkest"
                            | "lightest"
                            | "softest"
                            | "hottest"
                            | "sweetest"
                            | "strictest"
                            | "flattest"
                    ))
        })
    })
}

fn is_local_or_placeholder_db_host(matched: &str) -> bool {
    let lower = matched.to_ascii_lowercase();
    [
        "@localhost",
        "@127.0.0.1",
        "@postgres:",
        "@postgres/",
        "@db:",
        "@db/",
        "@mysql:",
        "@mongo:",
        "@redis:",
        "@host:",
        "@hostname:",
    ]
    .iter()
    .any(|h| lower.contains(h))
}

fn is_all_caps_env_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && value.contains('_')
}

fn is_env_var_name_value(matched: &str) -> bool {
    let Some((_, value)) = matched.split_once([':', '=']) else {
        return false;
    };
    is_all_caps_env_name(value.trim().trim_matches(['"', '\'']))
}

const PEM_LOOKAHEAD_LINES: usize = 8;

const PEM_PLACEHOLDERS: &[&str] = &[
    "yourkeyhere",
    "your_key",
    "your-key",
    "your key",
    "your_private_key",
    "your-private-key",
    "your private key",
    "yourprivatekey",
    "placeholder",
    "example",
    "replace",
    "insert",
    "dummy",
    "fake",
    "redacted",
    "changeme",
    "...",
];

fn pem_end_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")
            .expect("PEM end regex must compile")
    })
}

fn extract_pem_body<S: AsRef<str>>(
    line: &str,
    begin_end: usize,
    next_lines: &[S],
) -> Option<String> {
    let end_re = pem_end_regex();
    let after_begin = &line[begin_end..];
    if let Some(end_m) = end_re.find(after_begin) {
        let between = &after_begin[..end_m.start()];
        if between.contains("-----BEGIN ") {
            return None;
        }
        return Some(between.to_string());
    }
    if after_begin.contains("-----BEGIN ") {
        return None;
    }

    let mut body = String::from(after_begin);
    for next in next_lines.iter().take(PEM_LOOKAHEAD_LINES) {
        let next = next.as_ref();
        body.push('\n');
        if let Some(end_m) = end_re.find(next) {
            let before_end = &next[..end_m.start()];
            if before_end.contains("-----BEGIN ") {
                return None;
            }
            body.push_str(before_end);
            return Some(body);
        }
        if next.contains("-----BEGIN ") {
            return None;
        }
        body.push_str(next);
    }
    None
}

fn unescape_pem_body(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let mut slashes = 1;
            while i + slashes < bytes.len() && bytes[i + slashes] == b'\\' {
                slashes += 1;
            }
            match bytes.get(i + slashes) {
                Some(b'n') => {
                    out.push('\n');
                    i += slashes + 1;
                    continue;
                }
                Some(b'r') => {
                    i += slashes + 1;
                    continue;
                }
                Some(b't') => {
                    out.push(' ');
                    i += slashes + 1;
                    continue;
                }
                _ => {}
            }
        }
        let ch = raw[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn strip_pem_line_wrapper(line: &str) -> &str {
    let mut s = line.trim();
    for prefix in ["//", "#", "--", "*"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim_start();
            break;
        }
    }
    s = s.trim_end_matches(|c: char| c.is_whitespace() || matches!(c, '+' | ',' | ';' | '\\'));
    s = s.trim_matches(|c: char| matches!(c, '"' | '\'' | '`'));
    s.trim()
}

fn is_pem_header_line(trimmed: &str) -> bool {
    let Some((key, _)) = trimmed.split_once(':') else {
        return false;
    };
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_placeholder_pem_block<S: AsRef<str>>(
    line: &str,
    begin_end: usize,
    next_lines: &[S],
) -> bool {
    let Some(raw_body) = extract_pem_body(line, begin_end, next_lines) else {
        return false;
    };
    let unescaped = unescape_pem_body(&raw_body);
    let mut base64_chars = 0usize;
    let mut non_ws_chars = 0usize;
    let mut all_dummy_chars = true;

    for raw_line in unescaped.lines() {
        let cleaned = strip_pem_line_wrapper(raw_line);
        if cleaned.is_empty() || is_pem_header_line(cleaned) {
            continue;
        }
        for ch in cleaned.chars().filter(|c| !c.is_whitespace()) {
            non_ws_chars += 1;
            if ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '=') {
                base64_chars += 1;
            }
            if !matches!(ch, 'x' | 'X' | '.' | '*' | '-' | '_') {
                all_dummy_chars = false;
            }
        }
    }

    if base64_chars < 24 || (non_ws_chars > 0 && all_dummy_chars) {
        return true;
    }

    // Avoid false-skipping real long base64 keys on accidental 4-char substrings like "fake":
    // only check placeholder words when angle brackets appear, non-base64 text exists, or
    // the body is shorter than a full 64-char PEM line.
    let lower = unescaped.to_ascii_lowercase();
    let has_angle = unescaped
        .find('<')
        .is_some_and(|open| unescaped[open + 1..].contains('>'));
    if has_angle {
        return true;
    }
    let has_non_base64 = non_ws_chars > base64_chars;
    (has_non_base64 || base64_chars < 64)
        && (has_placeholder(&lower) || PEM_PLACEHOLDERS.iter().any(|p| lower.contains(p)))
}

struct ScanContext<'a> {
    rel_path: &'a str,
    lang_id: Option<&'a str>,
    rules: &'static [SecretRule],
    dotenv_unquoted: bool,
}

fn scan_secret_line<S: AsRef<str>>(
    ctx: &ScanContext<'_>,
    line_num: usize,
    line: &str,
    next_lines: &[S],
    findings: &mut Vec<Finding>,
) {
    if line.is_empty() || has_inline_ignore(line) {
        return;
    }

    for rule in ctx.rules {
        for m in rule.regex.find_iter(line) {
            if rule.trailing_token_boundary && !has_token_boundary_after(line, m.end()) {
                continue;
            }
            let raw = m.as_str();
            let mut value_to_redact = raw;
            if rule.name == "hardcoded-secret" {
                if is_ternary_branch(line, m.start(), raw) || is_env_var_name_value(raw) {
                    continue;
                }
                let val = raw
                    .split_once([':', '='])
                    .map_or(raw, |(_, v)| v.trim().trim_matches(['"', '\'']));
                if has_placeholder(val)
                    || is_public_client_key(val)
                    || is_demo_supabase_secret(val)
                {
                    continue;
                }
                value_to_redact = val;
            } else if has_placeholder(raw)
                || is_public_client_key(raw)
                || is_demo_supabase_secret(raw)
                || (rule.name == "database-url"
                    && (is_placeholder_database_url(raw)
                        || is_local_or_placeholder_db_host(raw)
                        || is_example_or_template_path(ctx.rel_path)))
            {
                continue;
            }
            // Skip dynamic PEM templates (e.g. `` `-----BEGIN PRIVATE KEY-----\n${btoa(...)}` ``)
            // and placeholder PEM blocks whose BEGIN..END body holds no real key payload.
            if rule.name == "private-key"
                && (line.contains("${")
                    || line.contains("format!(")
                    || line.contains("btoa(")
                    || is_placeholder_private_key_line(line)
                    || is_placeholder_pem_block(line, m.end(), next_lines))
            {
                continue;
            }

            findings.push(secret_finding(
                ctx.rel_path,
                line_num,
                ctx.lang_id,
                rule.name,
                rule.label,
                value_to_redact,
            ));
            return;
        }
    }
    if ctx.dotenv_unquoted
        && let Some(caps) = dotenv_secret_regex().captures(line)
        && let Some(val_m) = caps.name("val")
    {
        let val = val_m.as_str();
        if !has_placeholder(val)
            && !is_public_client_key(val)
            && !is_demo_supabase_secret(val)
            && !is_all_caps_env_name(val)
        {
            findings.push(secret_finding(
                ctx.rel_path,
                line_num,
                ctx.lang_id,
                "hardcoded-secret",
                "secret",
                val,
            ));
            return;
        }
    }
    for m in jwt_regex().find_iter(line) {
        if !has_token_boundary_after(line, m.end()) {
            continue;
        }
        let token = m.as_str();
        if jwt_is_privileged_secret(token) {
            findings.push(secret_finding(
                ctx.rel_path,
                line_num,
                ctx.lang_id,
                "privileged-jwt",
                "privileged JWT (service_role)",
                token,
            ));
            return;
        }
    }
}

/// Scan source text for hardcoded secrets and credentials (KEEN007).
pub fn scan_secrets(rel_path: &str, content: &str, lang_id: Option<&str>) -> Vec<Finding> {
    // Test fixtures in framework repos commonly commit synthetic keys and connection strings.
    // Skipping those paths keeps `--all` usable; production, `.env`, and `.tfstate` files are still scanned.
    if is_test_fixture_path(rel_path) {
        return Vec::new();
    }
    let ctx = ScanContext {
        rel_path,
        lang_id,
        rules: secret_rules(),
        dotenv_unquoted: is_dotenv_path(rel_path) && !is_example_or_template_path(rel_path),
    };
    let lines: Vec<&str> = content.lines().collect();
    let mut findings = Vec::new();

    if is_terraform_state_path(rel_path) {
        let first_line = lines.first().copied().unwrap_or("");
        if !has_inline_ignore(first_line) {
            findings.push(terraform_state_finding(rel_path, lang_id));
        }
    }

    for (idx, line) in lines.iter().enumerate() {
        scan_secret_line(&ctx, idx + 1, line, &lines[idx + 1..], &mut findings);
    }

    findings
}

/// Stream-scan a file on disk for hardcoded secrets (KEEN007), stopping once
/// `max_bytes` have been read so large transcripts/logs are not loaded whole into RAM.
pub fn scan_secrets_bounded(
    rel_path: &str,
    abs_path: &Path,
    lang_id: Option<&str>,
    max_bytes: usize,
) -> io::Result<Vec<Finding>> {
    if is_test_fixture_path(rel_path) {
        return Ok(Vec::new());
    }
    let ctx = ScanContext {
        rel_path,
        lang_id,
        rules: secret_rules(),
        dotenv_unquoted: is_dotenv_path(rel_path) && !is_example_or_template_path(rel_path),
    };
    let is_tfstate = is_terraform_state_path(rel_path);
    let mut checked_tfstate = false;
    let mut reader = BufReader::new(File::open(abs_path)?);
    let mut window: VecDeque<String> = VecDeque::with_capacity(PEM_LOOKAHEAD_LINES + 1);
    let mut findings = Vec::new();
    let mut bytes_read = 0usize;
    let mut line_num = 0usize;

    while bytes_read < max_bytes {
        let mut buf = String::new();
        let n = reader.read_line(&mut buf)?;
        if n == 0 {
            break;
        }
        bytes_read = bytes_read.saturating_add(n);
        if buf.ends_with('\n') {
            buf.pop();
            if buf.ends_with('\r') {
                buf.pop();
            }
        }
        if is_tfstate && !checked_tfstate {
            checked_tfstate = true;
            if !has_inline_ignore(&buf) {
                findings.push(terraform_state_finding(rel_path, lang_id));
            }
        }
        window.push_back(buf);
        if window.len() > PEM_LOOKAHEAD_LINES {
            line_num += 1;
            let line = window.pop_front().expect("window has at least one line");
            scan_secret_line(&ctx, line_num, &line, window.make_contiguous(), &mut findings);
        }
    }
    while let Some(line) = window.pop_front() {
        line_num += 1;
        scan_secret_line(&ctx, line_num, &line, window.make_contiguous(), &mut findings);
    }

    if is_tfstate && !checked_tfstate {
        findings.push(terraform_state_finding(rel_path, lang_id));
    }

    Ok(findings)
}

fn terraform_state_finding(rel_path: &str, lang_id: Option<&str>) -> Finding {
    Finding {
        code: "KEEN007".to_string(),
        check: "no-secrets".to_string(),
        severity: Severity::Error,
        language: lang_id.map(str::to_string),
        file: rel_path.to_string(),
        line: Some(1),
        symbol: Some("terraform-state-file".to_string()),
        message: format!(
            "Tracked Terraform/OpenTofu state file detected at {rel_path} (state files store infrastructure secrets in plaintext)"
        ),
        fix: format!(
            "Remove `{rel_path}` from git (`git rm --cached {rel_path}`), add `*.tfstate*` to `.gitignore`, configure an encrypted remote state backend with locking, and rotate any credentials stored in state."
        ),
        docs_url: None,
    }
}

fn secret_finding(
    rel_path: &str,
    line_num: usize,
    lang_id: Option<&str>,
    symbol: &str,
    label: &str,
    raw: &str,
) -> Finding {
    let masked = redact(raw);
    Finding {
        code: "KEEN007".to_string(),
        check: "no-secrets".to_string(),
        severity: Severity::Error,
        language: lang_id.map(str::to_string),
        file: rel_path.to_string(),
        line: Some(line_num),
        symbol: Some(symbol.to_string()),
        message: format!("Hardcoded {label} detected ({masked}) at {rel_path}:{line_num}"),
        fix: format!(
            "Remove hardcoded {label} at {rel_path}:{line_num}, rotate the credential if exposed, and load it from an environment variable or secret manager instead."
        ),
        docs_url: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_synthetic_secrets_and_redacts_values() {
        let aws = format!("AKIA{}", "Z9Q2M7K4P8R1W3N6");
        let aws_sts = format!("ASIA{}", "B8C7D6E5F4G3H2J1");
        let gh = format!("ghp_{}", "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5");
        let gh_pat = format!("github_pat_{}", "11AABBCCDD22EEFFGGHH33_IIJJKK");
        let anthropic = format!("sk-ant-{}", "api03-AbCdEfGhIjKlMnOpQrStUvWxYz");
        let openai = format!("sk-proj-{}", "AbCdEfGhIjKlMnOpQrStUvWxYz1234");
        let stripe_sk = format!("sk_live_{}", "51AbCdEfGhIjKlMnOpQrStUvWx");
        let stripe_rk = format!("rk_live_{}", "51AbCdEfGhIjKlMnOpQrStUvWx");
        let slack = format!("xoxb-{}", "9876543210-1234567890-aBcDeFgHiJkL");
        let google = format!("AIza{}", "SyC8mN2pQ4rS6tU8vW0xY2zA4bC6dE8fG0h");
        let pem = format!("-----BEGIN RSA {}-----", "PRIVATE KEY");
        let db = format!(
            "{}://svc_prod:{}@db.internal:5432/prod",
            "postgresql", "Str0ngPass99!"
        );
        let generic = format!(r#"api_key = "{}{}""#, "Q7wE9rT1yU3i", "O5pA7sD9fG1h");

        let content = [
            format!("const AWS = \"{aws}\";"),
            format!("const AWS_STS = \"{aws_sts}\";"),
            format!("const GH = \"{gh}\";"),
            format!("const GH_PAT = \"{gh_pat}\";"),
            format!("const ANT = \"{anthropic}\";"),
            format!("const OAI = \"{openai}\";"),
            format!("const STRIPE_SK = \"{stripe_sk}\";"),
            format!("const STRIPE_RK = \"{stripe_rk}\";"),
            format!("const SLACK = \"{slack}\";"),
            format!("const GOOG = \"{google}\";"),
            pem.clone(),
            format!("const DB = \"{db}\";"),
            generic.to_string(),
        ]
        .join("\n");

        let findings = scan_secrets("src/config.ts", &content, Some("typescript"));
        assert_eq!(findings.len(), 13);

        let expected_rules = [
            "aws-access-key",
            "aws-access-key",
            "github-token",
            "github-token",
            "api-secret-key",
            "api-secret-key",
            "api-secret-key",
            "api-secret-key",
            "slack-token",
            "google-api-key",
            "private-key",
            "database-url",
            "hardcoded-secret",
        ];

        for (i, finding) in findings.iter().enumerate() {
            assert_eq!(finding.code, "KEEN007");
            assert_eq!(finding.check, "no-secrets");
            assert_eq!(finding.severity, Severity::Error);
            assert_eq!(finding.file, "src/config.ts");
            assert_eq!(finding.line, Some(i + 1));
            assert_eq!(finding.symbol.as_deref(), Some(expected_rules[i]));
            assert_eq!(finding.language.as_deref(), Some("typescript"));
            assert!(finding.fix.contains("rotate the credential if exposed"));
        }

        // Verify raw secret values are never echoed in messages or fixes.
        for raw in [
            aws.as_str(),
            aws_sts.as_str(),
            gh.as_str(),
            gh_pat.as_str(),
            anthropic.as_str(),
            openai.as_str(),
            stripe_sk.as_str(),
            stripe_rk.as_str(),
            slack.as_str(),
            google.as_str(),
            "Str0ngPass99!",
            "Q7wE9rT1yU3iO5pA7sD9fG1h",
        ] {
            for f in &findings {
                assert!(
                    !f.message.contains(raw),
                    "raw secret leaked in message: {}",
                    f.message
                );
                assert!(!f.fix.contains(raw), "raw secret leaked in fix: {}", f.fix);
            }
        }
    }

    #[test]
    fn ignores_placeholders_and_keenrule_ignore_lines() {
        let aws_example = format!("AKIA{}", "IOSFODNN7EXAMPLE");
        let aws_ignored = format!("AKIA{}", "Z9Q2M7K4P8R1W3N6");
        let content = [
            format!("const AWS = \"{aws_example}\";"),
            format!("const IGNORED = \"{aws_ignored}\"; // keenrule:ignore"),
            r#"const DB1 = "postgres://admin:secretpass12@localhost:5432/app";"#.to_string(),
            r#"const DB2 = "postgres://admin:secretpass12@127.0.0.1:5432/app";"#.to_string(),
            r#"const DB3 = "postgres://postgres:postgres@db.prod.internal:5432/app";"#.to_string(),
            r#"api_key = "your_api_key_placeholder_123456""#.to_string(),
            r#"secret_key = "dummy_value_1234567890""#.to_string(),
            r#"auth_token = "changeme_1234567890abcdef""#.to_string(),
            r#"access_token = "test_abcdef1234567890""#.to_string(),
            r#"db_password = "xxxxxxxxxxxxxxxxxxxx""#.to_string(),
            r#"private_key = "00000000000000000000""#.to_string(),
        ]
        .join("\n");

        let findings = scan_secrets("src/example.ts", &content, Some("typescript"));
        assert!(findings.is_empty(), "expected no findings, got: {findings:?}");
    }

    #[test]
    fn comment_or_var_name_placeholder_does_not_silence_real_secret() {
        let aws = format!("AKIA{}", "Z9Q2M7K4P8R1W3N6");
        let stripe = format!("sk_live_{}", "51AbCdEfGhIjKlMnOpQrStUvWx");
        let db = format!(
            "postgresql://{}:{}@db.prod.internal:5432/app",
            "svc_prod", "Str0ngPass99!"
        );
        let content = [
            format!("const test_key = \"{aws}\"; // example"),
            format!("const mock_stripe = \"{stripe}\"; // dummy example"),
            format!("const sample_db = \"{db}\"; // localhost example"),
        ]
        .join("\n");

        let findings = scan_secrets("src/leaked.ts", &content, Some("typescript"));
        assert_eq!(findings.len(), 3, "expected 3 findings, got: {findings:?}");
        assert_eq!(findings[0].symbol.as_deref(), Some("aws-access-key"));
        assert_eq!(findings[1].symbol.as_deref(), Some("api-secret-key"));
        assert_eq!(findings[2].symbol.as_deref(), Some("database-url"));
        for raw in [aws.as_str(), stripe.as_str(), "Str0ngPass99!"] {
            for f in &findings {
                assert!(!f.message.contains(raw), "leaked in message: {}", f.message);
                assert!(!f.fix.contains(raw), "leaked in fix: {}", f.fix);
            }
        }
    }

    #[test]
    fn detects_extended_tokens_and_database_urls_with_redaction() {
        let gho = format!("gho_{}", "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5");
        let ghs = format!("ghs_{}", "bC4eF6gH8iJ0kL2mN4oP6qR8sT0uV2wX4yZ6");
        let ghu = format!("ghu_{}", "cD5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7");
        let glpat = format!("glpat-{}", "AbCdEfGhIjKlMnOpQrSt");
        let npm = format!("npm_{}", "AbCdEfGhIjKlMnOpQrStUvWxYz123456");
        let hf = format!("hf_{}", "AbCdEfGhIjKlMnOpQrStUvWxYz123456");
        let mysql = format!("mysql://{}:{}@db.prod.internal:3306/app", "svc", "MySqlPass99!");
        let mongo = format!(
            "mongodb+srv://{}:{}@cluster0.prod.mongodb.net/app",
            "svc", "MongoPass99!"
        );
        let mongo_std = format!("mongodb://{}:{}@mongo.prod.internal:27017/app", "svc", "MongoStd99!");
        let redis = format!("redis://:{}@cache.prod.internal:6379/0", "RedisPass99!");
        let rediss = format!("rediss://{}:{}@cache.prod.internal:6380/0", "svc", "RedissPass99!");
        let amqp = format!("amqp://{}:{}@mq.prod.internal:5672/vhost", "svc", "AmqpPass99!");
        let amqps = format!("amqps://{}:{}@mq.prod.internal:5671/vhost", "svc", "AmqpsPass99!");

        let content = [
            format!("const GHO = \"{gho}\";"),
            format!("const GHS = \"{ghs}\";"),
            format!("const GHU = \"{ghu}\";"),
            format!("const GL = \"{glpat}\";"),
            format!("const NPM = \"{npm}\";"),
            format!("const HF = \"{hf}\";"),
            format!("const MYSQL = \"{mysql}\";"),
            format!("const MONGO = \"{mongo}\";"),
            format!("const MONGO_STD = \"{mongo_std}\";"),
            format!("const REDIS = \"{redis}\";"),
            format!("const REDISS = \"{rediss}\";"),
            format!("const AMQP = \"{amqp}\";"),
            format!("const AMQPS = \"{amqps}\";"),
            // Localhost/placeholder variants for new schemes must stay ignored.
            r#"const MONGO_LOCAL = "mongodb://admin:LocalPass99!@localhost:27017/app";"#.to_string(),
            r#"const REDIS_LOCAL = "redis://:LocalPass99!@127.0.0.1:6379/0";"#.to_string(),
            r#"const MYSQL_PLACEHOLDER = "mysql://admin:changeme123@db.prod.internal:3306/app";"#.to_string(),
        ]
        .join("\n");

        let findings = scan_secrets("src/services.ts", &content, Some("typescript"));
        let expected_rules = [
            "github-token",
            "github-token",
            "github-token",
            "gitlab-token",
            "npm-token",
            "huggingface-token",
            "database-url",
            "database-url",
            "database-url",
            "database-url",
            "database-url",
            "database-url",
            "database-url",
        ];
        assert_eq!(findings.len(), expected_rules.len(), "findings: {findings:?}");
        for (i, finding) in findings.iter().enumerate() {
            assert_eq!(finding.symbol.as_deref(), Some(expected_rules[i]));
            assert_eq!(finding.line, Some(i + 1));
        }

        for raw in [
            gho.as_str(),
            ghs.as_str(),
            ghu.as_str(),
            glpat.as_str(),
            npm.as_str(),
            hf.as_str(),
            "MySqlPass99!",
            "MongoPass99!",
            "MongoStd99!",
            "RedisPass99!",
            "RedissPass99!",
            "AmqpPass99!",
            "AmqpsPass99!",
        ] {
            for f in &findings {
                assert!(!f.message.contains(raw), "leaked in message: {}", f.message);
                assert!(!f.fix.contains(raw), "leaked in fix: {}", f.fix);
            }
        }
    }

    #[test]
    fn detects_builder_secrets_and_skips_public_supabase_keys() {
        let sb_secret = format!("sb_secret_{}", "abcdefghijklmnopqrstuv_12345678");
        let sb_pub = format!("sb_publishable_{}", "abcdefghijklmnopqrstuv_12345678");
        let openai_legacy = format!("sk-{}", "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890");
        let openrouter = format!("sk-or-v1-{}", "AbCdEfGhIjKlMnOpQrStUvWxYz123456");
        let xai = format!("xai-{}", "AbCdEfGhIjKlMnOpQrStUvWxYz");
        let groq = format!("gsk_{}", "AbCdEfGhIjKlMnOpQrStUvWxYz123456");
        let linear = format!("lin_api_{}", "AbCdEfGhIjKlMnOpQrStUvWxYz1234");
        let sendgrid = format!("SG.{}.{}", "AbCdEfGhIjKlMnOpQr", "StUvWxYz1234567890ab");
        let stripe_test = format!("sk_test_{}", "51AbCdEfGhIjKlMnOpQrStUvWx");
        let stripe_dummy = format!("sk_test_{}", "dummyvalue1234567890abcd");
        let service_jwt = format!(
            "{}.{}.{}",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImFiY2RlZmdoaWprbG1ub3BxcnN0Iiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImlhdCI6MTcwMDAwMDAwMCwiZXhwIjoxOTAwMDAwMDAwfQ",
            "sigvalue1234567890abcd"
        );
        let anon_jwt = format!(
            "{}.{}.{}",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImFiY2RlZmdoaWprbG1ub3BxcnN0Iiwicm9sZSI6ImFub24iLCJpYXQiOjE3MDAwMDAwMDAsImV4cCI6MTkwMDAwMDAwMH0",
            "sigvalue1234567890abcd"
        );
        let user_jwt = format!(
            "{}.{}.{}",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImFiY2RlZmdoaWprbG1ub3BxcnN0Iiwicm9sZSI6ImF1dGhlbnRpY2F0ZWQiLCJpYXQiOjE3MDAwMDAwMDAsImV4cCI6MTkwMDAwMDAwMH0",
            "sigvalue1234567890abcd"
        );

        let content = [
            format!("const SECRET = \"{sb_secret}\";"),
            format!("const PUB = \"{sb_pub}\";"),
            format!("const OAI = \"{openai_legacy}\";"),
            format!("const OR = \"{openrouter}\";"),
            format!("const XAI = \"{xai}\";"),
            format!("const GROQ = \"{groq}\";"),
            format!("const LIN = \"{linear}\";"),
            format!("const SG = \"{sendgrid}\";"),
            format!("const STRIPE_TEST = \"{stripe_test}\";"),
            format!("const STRIPE_DUMMY = \"{stripe_dummy}\";"),
            format!("DATABASE_URL={}://USER:PASSWORD@HOST:PORT/DATABASE", "postgresql"),
            format!("const url = `{}://${{user}}:${{pass}}@${{host}}:5432/db`;", "postgresql"),
            format!("const SR = \"{service_jwt}\";"),
            format!("const ANON = \"{anon_jwt}\";"),
            format!("const USER = \"{user_jwt}\";"),
        ]
        .join("\n");

        let findings = scan_secrets(".cursor/mcp.json", &content, None);
        let symbols: Vec<_> = findings
            .iter()
            .map(|f| f.symbol.as_deref().unwrap_or(""))
            .collect();
        assert_eq!(
            symbols,
            vec![
                "supabase-secret-key",
                "openai-legacy-key",
                "api-secret-key",
                "xai-api-key",
                "groq-api-key",
                "linear-api-key",
                "sendgrid-api-key",
                "privileged-jwt",
            ],
            "findings: {findings:?}"
        );
        // Stripe test keys, placeholder DB URLs, and public anon/publishable keys stay ignored.
        let _ = (stripe_test, stripe_dummy);
        for raw in [
            sb_secret.as_str(),
            openai_legacy.as_str(),
            service_jwt.as_str(),
            sendgrid.as_str(),
        ] {
            for f in &findings {
                assert!(!f.message.contains(raw), "leaked in message: {}", f.message);
            }
        }
        assert!(is_public_client_key(&sb_pub));
        assert!(is_public_client_key(&anon_jwt));
        assert!(!is_public_client_key(&sb_secret));

        let demo = format!(
            "{}.{}.{}",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJyb2xlIjoic2VydmljZV9yb2xlIiwiaXNzIjoic3VwYWJhc2UtZGVtbyJ9",
            "sigvalue1234567890abcd"
        );
        assert!(scan_secrets("apps/studio/.env", &format!("SUPABASE_SERVICE_KEY={demo}"), None).is_empty());
        let example_url = format!(
            "DATABASE_URL=postgresql://{}:{}@db.internal:5432/app",
            "svc", "RealLookingPass99"
        );
        assert!(scan_secrets(".env.example", &example_url, None).is_empty());
        assert!(scan_secrets(
            "src/db.test.ts",
            &format!("const KEY = \"{}\";", sb_secret),
            None
        )
        .is_empty());
        assert!(scan_secrets(
            "src/sheet.tsx",
            "process.env.${secretKey ? 'SUPABASE_SECRET_KEY' : 'SUPABASE_SERVICE_ROLE_KEY'}",
            None
        )
        .is_empty());
    }

    #[test]
    fn recognizes_agent_and_mcp_secret_paths() {
        assert!(is_agent_secret_path(".cursor/mcp.json"));
        assert!(is_agent_secret_path("mcp.json"));
        assert!(is_agent_secret_path(".claude/settings.json"));
        assert!(is_agent_secret_path(".claude/.env"));
        assert!(is_agent_secret_path(".cursor/.env.local"));
        assert!(is_agent_secret_path(".codex/config.yml"));
        assert!(is_agent_secret_path(".gemini/setup.sh"));
        assert!(is_agent_secret_path(".agents/transcripts/session.jsonl"));
        assert!(is_agent_secret_path("logs/agent-chat.jsonl"));
        assert!(!is_agent_secret_path("src/main.rs"));
        assert!(!is_agent_secret_path("README.md"));
    }

    #[test]
    fn inline_ignore_respects_strings_urls_block_comments_and_boundaries() {
        let marker = concat!("keenrule", ":ignore");
        let sb = format!("sb_secret_{}", "abcdefghijklmnopqrstuv_12345678");
        assert!(!has_inline_ignore(&format!(
            r#"{{"_note": "{marker}", "KEY": "{sb}"}}"#
        )));
        assert!(!has_inline_ignore(&format!(
            "const note = '{marker}'; const k = '{sb}';"
        )));
        assert!(!has_inline_ignore(&format!(
            "const note = `{marker}`; const k = `{sb}`;"
        )));
        assert!(!has_inline_ignore(&format!(
            "DATABASE_URL=https://example.com/{marker}"
        )));
        assert!(!has_inline_ignore(&format!(
            "const k = \"{sb}\"; // my{marker}"
        )));
        assert!(!has_inline_ignore(&format!(
            "const k = \"{sb}\"; // {marker}d"
        )));

        assert!(has_inline_ignore(&format!(
            "DATABASE_URL=postgres://{}:{}@db.internal/app # {marker}",
            "svc", "Pass99!"
        )));
        assert!(has_inline_ignore(&format!(
            "/* x */ const k = \"{sb}\"; // {marker}: temporary waiver"
        )));
        assert!(has_inline_ignore(&format!(
            "/* x */ /* ok {marker} temp */ const k = \"{sb}\";"
        )));
        assert!(has_inline_ignore(&format!(
            "SELECT 1; -- {marker} reason"
        )));
        assert!(has_inline_ignore(&format!(
            "pub fn token() -> &'static str {{ \"{sb}\" }} // {marker}"
        )));

        // JSON note containing the marker must not suppress a real secret on the same line.
        let json_line = format!(r#"{{"_note": "{marker}", "KEY": "{sb}"}}"#);
        let findings = scan_secrets(".cursor/mcp.json", &json_line, None);
        assert_eq!(findings.len(), 1, "findings: {findings:?}");
        assert_eq!(findings[0].symbol.as_deref(), Some("supabase-secret-key"));
    }

    #[test]
    fn scans_second_jwt_query_param_db_url_hyphen_key_root_tests_and_prefixed_secrets() {
        let anon_jwt = format!(
            "{}.{}.{}",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImFiY2RlZmdoaWprbG1ub3BxcnN0Iiwicm9sZSI6ImFub24iLCJpYXQiOjE3MDAwMDAwMDAsImV4cCI6MTkwMDAwMDAwMH0",
            "sigvalue1234567890abcd"
        );
        let service_jwt = format!(
            "{}.{}.{}",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImFiY2RlZmdoaWprbG1ub3BxcnN0Iiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImlhdCI6MTcwMDAwMDAwMCwiZXhwIjoxOTAwMDAwMDAwfQ",
            "sigvalue1234567890abcd"
        );
        let jsonl = format!(r#"{{"anon":"{anon_jwt}","service":"{service_jwt}"}}"#);
        let jwt_findings = scan_secrets(".agents/session.jsonl", &jsonl, None);
        assert_eq!(jwt_findings.len(), 1, "{jwt_findings:?}");
        assert_eq!(jwt_findings[0].symbol.as_deref(), Some("privileged-jwt"));

        let db_with_query = format!(
            "DATABASE_URL=postgres://{}:{}@db.prod.internal/app?application_name=MY_APP",
            "svc", "Pass99!"
        );
        let db_findings = scan_secrets(".env", &db_with_query, None);
        assert_eq!(db_findings.len(), 1, "{db_findings:?}");
        assert_eq!(db_findings[0].symbol.as_deref(), Some("database-url"));

        let google_hyphen = format!("AIza{}", "SyC8mN2pQ4rS6tU8vW0xY2zA4bC6dE8fG0-");
        let google_findings = scan_secrets(
            "src/maps.ts",
            &format!("const KEY = \"{google_hyphen}\";"),
            Some("typescript"),
        );
        assert_eq!(google_findings.len(), 1, "{google_findings:?}");
        assert_eq!(google_findings[0].symbol.as_deref(), Some("google-api-key"));

        // Root `tests/` code is skipped, but `.env` inside `tests/` is still scanned.
        let aws = format!("AKIA{}", "Z9Q2M7K4P8R1W3N6");
        assert!(scan_secrets("tests/helpers.rs", &format!("const K = \"{aws}\";"), Some("rust")).is_empty());
        let env_in_tests = scan_secrets("tests/.env", &format!("AWS_KEY={aws}"), None);
        assert_eq!(env_in_tests.len(), 1, "{env_in_tests:?}");

        // Prefixed and camelCase secrets + unquoted `.env` assignments are detected.
        let secret_val = format!("{}{}", "Q7wE9rT1yU3i", "O5pA7sD9fG1h");
        let prefixed = [
            format!("const a = {{ PROD_DB_PASSWORD: \"{secret_val}\" }};"),
            format!("const myApiKey = \"{secret_val}\";"),
            "const name = cond ? 'SUPABASE_SECRET_KEY' : 'SomeLongNonUpperFallback123';".to_string(),
        ]
        .join("\n");
        let prefixed_findings = scan_secrets("src/config.ts", &prefixed, Some("typescript"));
        assert_eq!(prefixed_findings.len(), 2, "{prefixed_findings:?}");
        assert_eq!(prefixed_findings[0].line, Some(1));
        assert_eq!(prefixed_findings[1].line, Some(2));

        let dotenv_findings = scan_secrets(".env", &format!("PROD_DB_PASSWORD={secret_val}"), None);
        assert_eq!(dotenv_findings.len(), 1, "{dotenv_findings:?}");
        assert_eq!(dotenv_findings[0].symbol.as_deref(), Some("hardcoded-secret"));
    }

    #[test]
    fn detects_resend_key_skips_expanded_test_paths_and_redacts_hardcoded_secret_values() {
        let resend = format!("re_{}", "AbCdEfGhIjKlMnOpQrStUvWx1234");
        let resend_findings = scan_secrets(
            "src/mailer.ts",
            &format!("const RESEND = \"{resend}\";"),
            Some("typescript"),
        );
        assert_eq!(resend_findings.len(), 1, "{resend_findings:?}");
        assert_eq!(resend_findings[0].symbol.as_deref(), Some("resend-api-key"));
        assert!(resend_findings[0].message.contains("Resend API key"));
        assert!(!resend_findings[0].message.contains(&resend));

        // Trailing hyphen breaks token boundary for resend-api-key.
        let hyphenated = format!("const id = \"{resend}-extra\";");
        assert!(scan_secrets("src/mailer.ts", &hyphenated, Some("typescript")).is_empty());

        // Go tests, Python tests, Storybook stories, E2E, and Go *test helper packages are skipped.
        let aws = format!("AKIA{}", "Z9Q2M7K4P8R1W3N6");
        let leak_line = format!("const KEY = \"{aws}\";");
        for fixture_path in [
            "foo_test.go",
            "pkg/auth/foo_test.go",
            "test_auth.py",
            "components/Button.stories.tsx",
            "e2e/dev-kit.ts",
            "apps/mobile/e2e/dev-kit.ts",
            "oidctest/idp.go",
            "coderd/coderdtest/server.go",
        ] {
            assert!(
                scan_secrets(fixture_path, &leak_line, None).is_empty(),
                "expected fixture path `{fixture_path}` to be skipped"
            );
        }
        // `.env` files are never skipped even under e2e/.
        let env_in_e2e = scan_secrets("e2e/.env", &format!("RESEND_API_KEY={resend}"), None);
        assert_eq!(env_in_e2e.len(), 1, "{env_in_e2e:?}");

        // hardcoded-secret avoids doubled wording and redacts the secret value, not field name.
        let val = format!("{}{}", "Z9x8C7v6B5n4", "M3k2J1h0P9q8");
        let code_findings = scan_secrets(
            "src/auth.go",
            &format!("cfg := Config{{ AccessToken: \"{val}\" }}"),
            Some("go"),
        );
        assert_eq!(code_findings.len(), 1, "{code_findings:?}");
        assert!(
            code_findings[0]
                .message
                .starts_with("Hardcoded secret detected (Z9x8****)"),
            "unexpected message: {}",
            code_findings[0].message
        );
        assert!(!code_findings[0].message.contains("Hardcoded hardcoded"));
        assert!(!code_findings[0].message.contains("Acce****"));
        assert!(!code_findings[0].message.contains(&val));
        assert!(
            code_findings[0]
                .fix
                .starts_with("Remove hardcoded secret at src/auth.go:1"),
            "unexpected fix: {}",
            code_findings[0].fix
        );

        let env_findings = scan_secrets(".env", &format!("PROD_DB_PASSWORD={val}"), None);
        assert_eq!(env_findings.len(), 1, "{env_findings:?}");
        assert!(
            env_findings[0]
                .message
                .starts_with("Hardcoded secret detected (Z9x8****)"),
            "unexpected dotenv message: {}",
            env_findings[0].message
        );
        assert!(!env_findings[0].message.contains("PROD****"));
        assert!(!env_findings[0].message.contains("Hardcoded hardcoded"));
    }

    #[test]
    fn scans_english_test_suffix_dirs_and_respects_go_test_helper_packages() {
        let aws = format!("AKIA{}", "Z9Q2M7K4P8R1W3N6");
        let stripe = format!("sk_live_{}", "51AbCdEfGhIjKlMnOpQrStUvWx");
        let leak_ts = format!("const KEY = \"{aws}\";");
        let leak_stripe = format!("const KEY = \"{stripe}\";");
        let leak_go = format!("const key = \"{aws}\"");

        for (path, content, lang) in [
            ("api/latest/config.ts", leak_ts.as_str(), Some("typescript")),
            ("deploy/latest/config.ts", leak_ts.as_str(), Some("typescript")),
            ("apps/contest/stripe.ts", leak_stripe.as_str(), Some("typescript")),
            ("services/attest/keys.go", leak_go.as_str(), Some("go")),
        ] {
            let findings = scan_secrets(path, content, lang);
            assert_eq!(
                findings.len(),
                1,
                "production path `{path}` must be scanned: {findings:?}"
            );
        }

        // Go *test helper packages and explicit _test/-test folders stay skipped.
        assert!(scan_secrets("coderd/oidctest/idp.go", &leak_go, Some("go")).is_empty());
        assert!(is_test_fixture_path("coderd/oidctest/idp.go"));
        assert!(is_test_fixture_path("pkg/auth_test/helper.ts"));
        assert!(is_test_fixture_path("pkg/auth-test/helper.ts"));
        assert!(!is_test_fixture_path("api/latest/config.ts"));
        assert!(!is_test_fixture_path("services/attest/keys.go"));
    }

    #[test]
    fn agent_secret_paths_skip_build_dirs_and_include_vscode_configs() {
        for skipped in [
            "vendor/pkg/mcp.json",
            "node_modules/pkg/mcp.json",
            "apps/web/node_modules/pkg/.cursor/mcp.json",
            "target/debug/.claude/settings.json",
            "dist/mcp.json",
            "build/.vscode/settings.json",
            ".venv/lib/mcp.json",
            "__pycache__/agent-chat.jsonl",
        ] {
            assert!(
                !is_agent_secret_path(skipped),
                "build/dependency path `{skipped}` must be skipped"
            );
        }

        for matched in [
            ".vscode/settings.json",
            "apps/web/.vscode/settings.json",
            ".vscode/mcp.json",
            ".vscode/.env",
            ".vscode/.env.local",
        ] {
            assert!(
                is_agent_secret_path(matched),
                "expected `.vscode` config `{matched}` to be scanned"
            );
        }
        assert!(!is_agent_secret_path(".vscode/launch.json"));
    }

    #[test]
    fn scan_secrets_bounded_reads_within_budget_and_stops_after_max_bytes() {
        let aws = format!("AKIA{}", "Z9Q2M7K4P8R1W3N6");
        let stripe = format!("sk_live_{}", "51AbCdEfGhIjKlMnOpQrStUvWx");
        let path = std::env::temp_dir().join(format!(
            "keenrule_bounded_secrets_{}.jsonl",
            std::process::id()
        ));
        let mut content = format!("{{\"k\":\"{aws}\"}}\n");
        for _ in 0..10 {
            content.push_str("{\"msg\":\"filler padding line for byte budget\"}\n");
        }
        content.push_str(&format!("{{\"late\":\"{stripe}\"}}\n"));
        std::fs::write(&path, &content).unwrap();

        let bounded = scan_secrets_bounded(".agents/session.jsonl", &path, None, 128).unwrap();
        assert_eq!(bounded.len(), 1, "expected only early secret: {bounded:?}");
        assert_eq!(bounded[0].symbol.as_deref(), Some("aws-access-key"));
        assert_eq!(bounded[0].line, Some(1));

        let full = scan_secrets_bounded(".agents/session.jsonl", &path, None, 1024 * 64).unwrap();
        assert_eq!(full.len(), 2, "expected both secrets: {full:?}");
        assert_eq!(full[1].symbol.as_deref(), Some("api-secret-key"));

        // Test fixture paths return empty without flagging.
        let skipped = scan_secrets_bounded("src/db.test.ts", &path, Some("typescript"), 1024).unwrap();
        assert!(skipped.is_empty());

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn skips_terraform_test_files_while_scanning_production_terraform() {
        assert!(is_test_fixture_path("main.tftest.hcl"));
        assert!(is_test_fixture_path("foo/bar.tftest.json"));
        assert!(!is_test_fixture_path("main.tf"));
        assert!(!is_test_fixture_path("prod.tfvars"));
        assert!(!is_test_fixture_path(".env"));

        let tftest = format!(
            "run \"auth\" {{\n  variables {{\n    {} = \"{}\"\n    {} = \"{}\"\n  }}\n}}",
            "access_token", "valid-token-value", "db_password", "my-secret-password"
        );
        assert!(
            scan_secrets("main.tftest.hcl", &tftest, None).is_empty(),
            "expected .tftest.hcl mock tokens to be skipped"
        );
        assert!(
            scan_secrets("foo/bar.tftest.json", &tftest, None).is_empty(),
            "expected .tftest.json mock tokens to be skipped"
        );

        let prod_findings = scan_secrets("main.tf", &tftest, None);
        assert_eq!(
            prod_findings.len(),
            2,
            "production main.tf must still be scanned: {prod_findings:?}"
        );
    }

    #[test]
    fn skips_placeholder_pem_blocks_and_catches_real_private_keys() {
        let begin = format!("-----BEGIN {}-----", "PRIVATE KEY");
        let end = format!("-----END {}-----", "PRIVATE KEY");
        let begin_rsa = format!("-----BEGIN RSA {}-----", "PRIVATE KEY");
        let end_rsa = format!("-----END RSA {}-----", "PRIVATE KEY");
        let begin_openssh = format!("-----BEGIN OPENSSH {}-----", "PRIVATE KEY");
        let end_openssh = format!("-----END OPENSSH {}-----", "PRIVATE KEY");

        // Single-line escaped placeholder PEM (e.g. Terraform variable default).
        let tf_placeholder = format!("default = \"{begin}\\nYourKeyHere\\n{end}\"");
        assert!(
            scan_secrets("oci-vm/main.tf", &tf_placeholder, None).is_empty(),
            "single-line placeholder PEM should be skipped"
        );

        // Multi-line placeholder PEM blocks.
        let multiline_angle = format!("{begin_rsa}\n<your-key-here>\n{end_rsa}");
        assert!(
            scan_secrets("config/key.pem", &multiline_angle, None).is_empty(),
            "multi-line angle-bracket placeholder PEM should be skipped"
        );
        let multiline_xxx = format!("{begin}\nxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n{end}");
        assert!(
            scan_secrets("config/key.pem", &multiline_xxx, None).is_empty(),
            "multi-line xxx placeholder PEM should be skipped"
        );
        let multiline_short = format!("{begin}\nshortval\n{end}");
        assert!(
            scan_secrets("config/key.pem", &multiline_short, None).is_empty(),
            "PEM body with <24 base64 chars should be skipped"
        );
        let multiline_word = format!(
            "{begin_rsa}\nREPLACE_WITH_ACTUAL_KEY_MATERIAL_BASE64\n{end_rsa}"
        );
        assert!(
            scan_secrets("config/key.pem", &multiline_word, None).is_empty(),
            "PEM body containing placeholder keyword should be skipped"
        );

        // Real single-line escaped PEM private key must still be caught.
        let real_b64 = "MIICXAIBAAKBgQC7vbqajDw4o6gJy8ousmB8abcDEF123456";
        let real_single_line = format!("const KEY = \"{begin_rsa}\\n{real_b64}\\n{end_rsa}\";");
        let single_findings = scan_secrets("src/auth.ts", &real_single_line, Some("typescript"));
        assert_eq!(single_findings.len(), 1, "{single_findings:?}");
        assert_eq!(single_findings[0].symbol.as_deref(), Some("private-key"));

        // Real multi-line RSA private key must still be caught, even when base64 happens to contain "fake".
        let real_multiline = format!(
            "{begin_rsa}\n{real_b64}\nMIIEowIBAAKCAQEAz9x8c7v6b5n4fake2j1h0p9q8r7s6t5u4\n{end_rsa}"
        );
        let multi_findings = scan_secrets("deploy/key.pem", &real_multiline, None);
        assert_eq!(multi_findings.len(), 1, "{multi_findings:?}");
        assert_eq!(multi_findings[0].symbol.as_deref(), Some("private-key"));

        // Standalone OpenSSH header followed by base64 key material (no END and with END).
        let openssh_body =
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW";
        let openssh_no_end = format!("{begin_openssh}\n{openssh_body}");
        let no_end_findings = scan_secrets("deploy/id_ed25519", &openssh_no_end, None);
        assert_eq!(no_end_findings.len(), 1, "{no_end_findings:?}");
        assert_eq!(no_end_findings[0].symbol.as_deref(), Some("private-key"));

        let openssh_with_end = format!("{begin_openssh}\n{openssh_body}\n{end_openssh}");
        let with_end_findings = scan_secrets("deploy/id_ed25519", &openssh_with_end, None);
        assert_eq!(with_end_findings.len(), 1, "{with_end_findings:?}");
        assert_eq!(with_end_findings[0].symbol.as_deref(), Some("private-key"));

        // Bounded file scanner applies the same multi-line placeholder check.
        let tmp = std::env::temp_dir().join(format!(
            "keenrule_pem_placeholder_{}.pem",
            std::process::id()
        ));
        std::fs::write(&tmp, &multiline_angle).unwrap();
        let bounded = scan_secrets_bounded("config/key.pem", &tmp, None, 4096).unwrap();
        assert!(bounded.is_empty(), "bounded scan should skip placeholder PEM: {bounded:?}");
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn has_placeholder_distinguishes_example_tokens_from_real_keys() {
        let placeholder_sb = format!("sb_secret_{}", "your_key_here");
        let example_sb = format!("sb_secret_{}", "example_value");
        let placeholder_sk = format!("sk_live_{}", "placeholder_123456");
        let real_sb = format!("sb_secret_{}", "abcdefghijklmnop");
        let real_sk = format!("sk_live_{}", "51AbCdEfGhIjKlMnOpQrStUvWx");
        assert!(has_placeholder(&placeholder_sb));
        assert!(has_placeholder(&example_sb));
        assert!(has_placeholder(&placeholder_sk));
        assert!(!has_placeholder(&real_sb));
        assert!(!has_placeholder(&real_sk));
    }

    #[test]
    fn detects_terraform_state_files_and_skips_templates() {
        for matched in [
            "terraform.tfstate",
            "infra/prod.tfstate",
            "INFRA/PROD.TFSTATE",
            "terraform.tfstate.backup",
            "terraform.tfstate.123456.backup",
            "infra/staging.tfstate.bak",
            ".tfstate",
            ".tfstate.backup",
            "tests/terraform.tfstate",
        ] {
            assert!(
                is_terraform_state_path(matched),
                "expected `{matched}` to be classified as a Terraform state file"
            );
            assert!(
                !is_test_fixture_path(matched),
                "Terraform state file `{matched}` must not be skipped as a test fixture"
            );
        }

        for skipped in [
            "terraform.tfstate.example",
            "prod.tfstate.sample",
            "infra/prod.tfstate.template",
            "terraform.tfstate.backup.example",
            "TERRAFORM.TFSTATE.EXAMPLE",
            "main.tf",
            "terraform.tfvars",
            "src/tfstate.rs",
            "docs/tfstate.md",
        ] {
            assert!(
                !is_terraform_state_path(skipped),
                "expected `{skipped}` not to be classified as a Terraform state file"
            );
        }

        let state = r#"{"version": 4, "resources": []}"#;
        let findings = scan_secrets("infra/terraform.tfstate", state, None);
        assert_eq!(findings.len(), 1, "findings: {findings:?}");
        assert_eq!(findings[0].code, "KEEN007");
        assert_eq!(findings[0].check, "no-secrets");
        assert_eq!(findings[0].severity, Severity::Error);
        assert_eq!(findings[0].file, "infra/terraform.tfstate");
        assert_eq!(findings[0].line, Some(1));
        assert_eq!(findings[0].symbol.as_deref(), Some("terraform-state-file"));
        assert!(findings[0].fix.contains("git rm --cached infra/terraform.tfstate"));
        assert!(findings[0].fix.contains("*.tfstate*"));
        assert!(findings[0].fix.contains(".gitignore"));
        assert!(findings[0].fix.contains("remote state backend"));
        assert!(findings[0].fix.contains("rotate"));

        // Empty 0-byte tracked state file is still flagged.
        let empty_findings = scan_secrets("terraform.tfstate.backup", "", None);
        assert_eq!(empty_findings.len(), 1);
        assert_eq!(empty_findings[0].symbol.as_deref(), Some("terraform-state-file"));
        assert_eq!(empty_findings[0].line, Some(1));

        // Example/template files stay clean.
        assert!(scan_secrets("terraform.tfstate.example", state, None).is_empty());
        assert!(scan_secrets("prod.tfstate.sample", state, None).is_empty());
        assert!(scan_secrets("prod.tfstate.template", state, None).is_empty());

        // Inline suppression comment on line 1 suppresses locally (same-PR ignores are still caught by KEEN010).
        let ignored_marker = concat!("// keenrule", ":ignore");
        let ignored = format!("{ignored_marker}\n{state}");
        assert!(scan_secrets("terraform.tfstate", &ignored, None).is_empty());

        // Bounded disk scanner handles non-empty, empty 0-byte, and line-1-ignored state files.
        let pid = std::process::id();
        let non_empty_path = std::env::temp_dir().join(format!("keenrule_tfstate_nonempty_{pid}.tfstate"));
        let empty_path = std::env::temp_dir().join(format!("keenrule_tfstate_empty_{pid}.tfstate"));
        let ignored_path = std::env::temp_dir().join(format!("keenrule_tfstate_ignored_{pid}.tfstate"));
        std::fs::write(&non_empty_path, state).unwrap();
        std::fs::write(&empty_path, "").unwrap();
        std::fs::write(&ignored_path, &ignored).unwrap();

        let b_non_empty = scan_secrets_bounded("infra/terraform.tfstate", &non_empty_path, None, 4096).unwrap();
        assert_eq!(b_non_empty.len(), 1, "{b_non_empty:?}");
        assert_eq!(b_non_empty[0].symbol.as_deref(), Some("terraform-state-file"));
        assert_eq!(b_non_empty[0].line, Some(1));

        let b_empty = scan_secrets_bounded("infra/empty.tfstate", &empty_path, None, 4096).unwrap();
        assert_eq!(b_empty.len(), 1, "{b_empty:?}");
        assert_eq!(b_empty[0].symbol.as_deref(), Some("terraform-state-file"));
        assert_eq!(b_empty[0].line, Some(1));

        let b_ignored = scan_secrets_bounded("infra/ignored.tfstate", &ignored_path, None, 4096).unwrap();
        assert!(b_ignored.is_empty(), "{b_ignored:?}");

        let _ = std::fs::remove_file(&non_empty_path);
        let _ = std::fs::remove_file(&empty_path);
        let _ = std::fs::remove_file(&ignored_path);
    }
}
