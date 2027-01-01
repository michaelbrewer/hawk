use crate::report::{Finding, Severity};
use regex::Regex;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;
use walkdir::WalkDir;

pub const RULE_CODE: &str = "HAWK011";
pub const CHECK_NAME: &str = "backend-exposure";

fn is_skipped_project_dir(name: &str) -> bool {
    matches!(
        name,
        "node_modules"
            | ".git"
            | "target"
            | ".next"
            | "dist"
            | "build"
            | "vendor"
            | ".venv"
            | ".turbo"
            | "out"
            | "coverage"
    )
}

/// Detected Supabase project metadata gathered in a single bounded workspace scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupabaseContext {
    pub is_supabase: bool,
    pub exposed_schemas: Vec<String>,
}

fn dir_has_supabase_markers(dir: &Path) -> bool {
    dir.join("supabase").join("migrations").is_dir()
        || fs::read_to_string(dir.join("package.json"))
            .ok()
            .is_some_and(|s| s.contains("@supabase/"))
}

/// Detect Supabase usage and PostgREST-exposed schemas (`[api].schemas`) at the repo root
/// or in monorepo sub-projects in a single bounded walk (max depth 3, max 256 dirs).
pub fn detect_supabase_context(root: &Path) -> SupabaseContext {
    let mut is_supabase = false;
    let mut exposed_schemas = Vec::new();

    let root_config = root.join("supabase").join("config.toml");
    if root_config.is_file() {
        is_supabase = true;
        if let Some(schemas) = parse_supabase_config_schemas(&root_config) {
            return SupabaseContext {
                is_supabase: true,
                exposed_schemas: schemas,
            };
        }
    }
    if !is_supabase && dir_has_supabase_markers(root) {
        is_supabase = true;
    }

    let mut visited = 0usize;
    let walker = WalkDir::new(root)
        .max_depth(3)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            entry.file_type().is_dir()
                && !is_skipped_project_dir(&entry.file_name().to_string_lossy())
        });

    for entry in walker.flatten() {
        if entry.depth() == 0 {
            continue;
        }
        visited += 1;
        if visited > 256 {
            break;
        }
        let dir = entry.path();
        let config_path = dir.join("supabase").join("config.toml");
        if config_path.is_file() {
            is_supabase = true;
            if let Some(schemas) = parse_supabase_config_schemas(&config_path) {
                for schema in schemas {
                    if !exposed_schemas.contains(&schema) {
                        exposed_schemas.push(schema);
                    }
                }
            }
        } else if !is_supabase && dir_has_supabase_markers(dir) {
            is_supabase = true;
        }
    }

    if exposed_schemas.is_empty() {
        exposed_schemas.push("public".to_string());
    }
    SupabaseContext {
        is_supabase,
        exposed_schemas,
    }
}

/// Detect Supabase usage at the repo root or in monorepo sub-projects (bounded depth 3).
pub fn repo_looks_like_supabase(root: &Path) -> bool {
    detect_supabase_context(root).is_supabase
}

fn parse_supabase_config_schemas(config_path: &Path) -> Option<Vec<String>> {
    let raw = fs::read_to_string(config_path).ok()?;
    let value = toml::from_str::<toml::Value>(&raw).ok()?;
    let arr = value.get("api")?.get("schemas")?.as_array()?;
    let mut schemas = Vec::new();
    for item in arr {
        if let Some(s) = item.as_str() {
            let lower = s.trim().to_ascii_lowercase();
            if !lower.is_empty() && !schemas.contains(&lower) {
                schemas.push(lower);
            }
        }
    }
    (!schemas.is_empty()).then_some(schemas)
}

/// Return PostgREST-exposed schema names declared in `supabase/config.toml` (`[api].schemas`),
/// defaulting to `["public"]` when absent or unspecified.
pub fn supabase_exposed_schemas(root: &Path) -> Vec<String> {
    detect_supabase_context(root).exposed_schemas
}

fn public_secret_env_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\b(?:NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|NUXT_PUBLIC_|GATSBY_|VUE_APP_|PUBLIC_)[A-Z0-9_]*(?:SERVICE_ROLE|SECRET_KEY|PRIVATE_KEY|DB_PASSWORD|DATABASE_URL|ACCESS_TOKEN|AUTH_TOKEN)[A-Z0-9_]*\b",
        )
        .expect("public secret env regex must compile")
    })
}

fn service_role_ref_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:(?:process\.env|import\.meta\.env)\.(?:[A-Z0-9_]*SERVICE_ROLE[A-Z0-9_]*|SUPABASE_SECRET_KEY|SUPABASE_SERVICE_KEY)\b|(?:process\.env|import\.meta\.env)\s*\[\s*["'](?:[A-Z0-9_]*SERVICE_ROLE[A-Z0-9_]*|SUPABASE_SECRET_KEY|SUPABASE_SERVICE_KEY)["']\s*\]|\{[^}]*\b(?:[A-Z0-9_]*SERVICE_ROLE[A-Z0-9_]*|SUPABASE_SECRET_KEY|SUPABASE_SERVICE_KEY)\b[^}]*\}\s*=\s*(?:process\.env|import\.meta\.env)\b)"#,
        )
        .expect("service role regex must compile")
    })
}

fn hardcoded_sb_secret_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\bsb_secret_[A-Za-z0-9_-]{8,}").expect("sb_secret regex must compile")
    })
}

fn pages_server_export_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?m)^\s*export\s+(?:(?:async\s+)?function\s+get(?:Static|ServerSide)Props\b|(?:const|let|var)\s+get(?:Static|ServerSide)Props\b)",
        )
        .expect("pages server export regex must compile")
    })
}

fn create_table_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?is)^\s*CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?P<name>(?:"?[A-Za-z_][\w$]*"?\s*\.\s*)?"?[A-Za-z_][\w$]*"?)"#,
        )
        .expect("create table regex must compile")
    })
}

fn alter_table_enable_rls_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?is)\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?P<name>(?:"?[A-Za-z_][\w$]*"?\s*\.\s*)?"?[A-Za-z_][\w$]*"?)\b.*\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b"#,
        )
        .expect("alter table enable rls regex must compile")
    })
}

fn rls_disable_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b")
            .expect("rls disable regex must compile")
    })
}

fn firebase_allow_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\ballow\s+(?P<ops>(?:read|write|create|update|delete|get|list)(?:\s*,\s*(?:read|write|create|update|delete|get|list))*)\s*(?:;|:\s*if\s+true\s*(?:[;}]|\z))",
        )
        .expect("firebase allow regex must compile")
    })
}

fn rtdb_open_write_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)"\.write"\s*:\s*(?:true\b|"\s*true\s*")"#)
            .expect("rtdb write regex must compile")
    })
}

fn rtdb_open_read_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)"\.read"\s*:\s*(?:true\b|"\s*true\s*")"#)
            .expect("rtdb read regex must compile")
    })
}

fn is_server_only_path(lower_path: &str) -> bool {
    let base = lower_path.rsplit('/').next().unwrap_or(lower_path);
    if matches!(
        base,
        "middleware.ts"
            | "middleware.js"
            | "middleware.mjs"
            | "middleware.mts"
            | "middleware.cjs"
            | "route.ts"
            | "route.tsx"
            | "route.js"
            | "route.jsx"
            | "route.mjs"
            | "route.mts"
    ) || base.ends_with(".server.ts")
        || base.ends_with(".server.js")
        || base.ends_with(".server.tsx")
        || base.ends_with(".server.jsx")
        || base.ends_with(".server.mjs")
    {
        return true;
    }
    lower_path.contains("/api/")
        || lower_path.starts_with("api/")
        || lower_path.contains("/server/")
        || lower_path.starts_with("server/")
        || lower_path.contains("supabase/functions/")
        || lower_path.contains("/functions/")
        || lower_path.contains("/app/api/")
        || lower_path.contains("/pages/api/")
}

fn is_nextjs_server_entrypoint(base: &str) -> bool {
    matches!(
        base,
        "page.tsx"
            | "page.jsx"
            | "layout.tsx"
            | "layout.jsx"
            | "loading.tsx"
            | "loading.jsx"
            | "error.tsx"
            | "error.jsx"
            | "not-found.tsx"
            | "not-found.jsx"
            | "template.tsx"
            | "template.jsx"
    )
}

fn has_client_dir(lower_path: &str) -> bool {
    lower_path.rsplit_once('/').is_some_and(|(parent, _)| {
        parent.split('/').any(|seg| {
            matches!(
                seg,
                "components"
                    | "hooks"
                    | "pages"
                    | "client"
                    | "browser"
                    | "frontend"
                    | "public"
                    | "views"
                    | "screens"
            )
        })
    })
}

/// True when the path is a client bundle candidate rather than a server route.
pub fn is_client_code_path(rel_path: &str) -> bool {
    let p = rel_path.replace('\\', "/").to_ascii_lowercase();
    let p = p.trim_start_matches("./");
    if is_server_only_path(p) {
        return false;
    }
    let base = p.rsplit('/').next().unwrap_or(p);
    if is_nextjs_server_entrypoint(base) {
        return false;
    }
    if p.ends_with(".tsx")
        || p.ends_with(".jsx")
        || p.ends_with(".vue")
        || p.ends_with(".svelte")
        || p.ends_with(".astro")
    {
        return true;
    }
    let is_script = p.ends_with(".ts")
        || p.ends_with(".js")
        || p.ends_with(".mjs")
        || p.ends_with(".mts");
    is_script && has_client_dir(p)
}

fn is_src_client_module(lower_path: &str, content: &str) -> bool {
    let is_script = lower_path.ends_with(".ts")
        || lower_path.ends_with(".js")
        || lower_path.ends_with(".mjs")
        || lower_path.ends_with(".mts");
    if !is_script {
        return false;
    }
    let under_src_or_apps =
        lower_path.starts_with("src/") || lower_path.starts_with("apps/") || lower_path.contains("/src/");
    if !under_src_or_apps {
        return false;
    }
    content.contains("from \"react\"")
        || content.contains("from 'react'")
        || content.contains("from \"react-dom")
        || content.contains("from 'react-dom")
        || content.contains("window.")
        || content.contains("document.")
        || content.contains("localStorage")
        || content.contains("createBrowserClient")
}

pub fn is_sql_path(rel_path: &str) -> bool {
    rel_path.to_ascii_lowercase().ends_with(".sql")
}

fn is_supabase_migration_sql(rel_path: &str) -> bool {
    let p = rel_path.replace('\\', "/").to_ascii_lowercase();
    let p = p.trim_start_matches("./");
    p.ends_with(".sql")
        && !crate::secrets::is_test_fixture_path(p)
        && (p.starts_with("supabase/migrations/") || p.contains("/supabase/migrations/"))
}

fn is_orm_migration_sql(rel_path: &str) -> bool {
    let p = rel_path.replace('\\', "/").to_ascii_lowercase();
    let p = p.trim_start_matches("./");
    p.ends_with(".sql")
        && !crate::secrets::is_test_fixture_path(p)
        && (p.starts_with("prisma/migrations/")
            || p.contains("/prisma/migrations/")
            || p.starts_with("drizzle/")
            || p.contains("/drizzle/"))
}

pub fn is_firebase_rules_path(rel_path: &str) -> bool {
    let p = rel_path.replace('\\', "/").to_ascii_lowercase();
    let base = p.rsplit('/').next().unwrap_or(&p);
    matches!(
        base,
        "firestore.rules" | "storage.rules" | "database.rules.json" | "firebase.rules"
    ) || p.ends_with(".rules")
}

pub fn is_exposure_scan_path(rel_path: &str) -> bool {
    let p = rel_path.replace('\\', "/").to_ascii_lowercase();
    let base = p.rsplit('/').next().unwrap_or(&p);
    is_sql_path(&p)
        || is_firebase_rules_path(&p)
        || is_client_code_path(&p)
        || base == ".env"
        || base.starts_with(".env.")
        || matches!(
            base,
            "vercel.json"
                | "netlify.toml"
                | "wrangler.toml"
                | "wrangler.json"
                | "wrangler.jsonc"
                | "docker-compose.yml"
                | "docker-compose.yaml"
                | "compose.yml"
                | "compose.yaml"
                | "dockerfile"
        )
        || base.starts_with("dockerfile.")
        || base.ends_with(".dockerfile")
        || (base.starts_with("docker-compose.")
            && (base.ends_with(".yml") || base.ends_with(".yaml")))
        || p.ends_with(".ts")
        || p.ends_with(".js")
        || p.ends_with(".tsx")
        || p.ends_with(".jsx")
        || p.ends_with(".mjs")
        || p.ends_with(".cjs")
        || p.ends_with(".mts")
        || p.ends_with(".vue")
        || p.ends_with(".svelte")
        || p.ends_with(".astro")
}

fn is_allowlisted_public_env(name: &str) -> bool {
    name.contains("ANON")
        || name.contains("PUBLISHABLE")
        || name.contains("FIREBASE_DATABASE_URL")
        || name.contains("MAPBOX_ACCESS_TOKEN")
        || name.contains("MAPBOX_TOKEN")
        || name.contains("STOREFRONT_ACCESS_TOKEN")
        || name.contains("CONTENTFUL_ACCESS_TOKEN")
        || (name.ends_with("_URL") && !name.contains("DATABASE_URL"))
}

/// Replace non-`\n` characters in a leading Astro `--- ... ---` server frontmatter block
/// with spaces so line numbers stay aligned while client-side checks skip server-only frontmatter.
fn mask_astro_frontmatter(content: &str) -> String {
    let mut pos = 0;
    let mut open_start = None;
    let mut close_end = None;

    for raw_line in content.split_inclusive('\n') {
        let line = raw_line.trim_end_matches(['\r', '\n']);
        let trimmed = if pos == 0 {
            line.trim_start_matches('\u{feff}').trim()
        } else {
            line.trim()
        };
        let line_end = pos + raw_line.len();
        if open_start.is_none() {
            if trimmed.is_empty() {
                pos = line_end;
                continue;
            }
            if trimmed == "---" {
                open_start = Some(pos);
                pos = line_end;
                continue;
            }
            return content.to_string();
        }
        if trimmed == "---" {
            close_end = Some(line_end);
            break;
        }
        pos = line_end;
    }

    let (Some(start), Some(end)) = (open_start, close_end) else {
        return content.to_string();
    };

    let mut out = String::with_capacity(content.len());
    out.push_str(&content[..start]);
    for ch in content[start..end].chars() {
        if ch == '\n' {
            out.push('\n');
        } else {
            out.push(' ');
        }
    }
    out.push_str(&content[end..]);
    out
}

/// Scan a file for backend exposure mistakes common in AI-built apps (HAWK011).
pub fn scan_exposure(rel_path: &str, content: &str, supabase_repo: bool) -> Vec<Finding> {
    scan_exposure_with_schemas(rel_path, content, supabase_repo, &["public".to_string()])
}

/// Scan a file for backend exposure mistakes (HAWK011), scoping `table-without-rls`
/// warnings to unqualified tables and the given PostgREST-exposed schemas.
pub fn scan_exposure_with_schemas(
    rel_path: &str,
    content: &str,
    supabase_repo: bool,
    exposed_schemas: &[String],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let lower_path = rel_path.replace('\\', "/").to_ascii_lowercase();
    let trimmed_path = lower_path.trim_start_matches("./");
    let test_path = crate::secrets::is_test_fixture_path(trimmed_path);
    let example_path = trimmed_path.contains("/example/")
        || trimmed_path.contains("/examples/")
        || trimmed_path.starts_with("examples/");
    let has_use_server = content.contains("\"use server\"") || content.contains("'use server'");
    let has_use_client = content.contains("\"use client\"") || content.contains("'use client'");
    let pages_server = pages_server_export_regex().is_match(content);

    let client_base = !test_path
        && !example_path
        && !has_use_server
        && !is_server_only_path(trimmed_path)
        && (has_use_client
            || is_client_code_path(trimmed_path)
            || is_src_client_module(trimmed_path, content));
    let client = client_base && (has_use_client || !pages_server);
    let sql_file = is_sql_path(trimmed_path);
    let astro_masked = trimmed_path
        .ends_with(".astro")
        .then(|| mask_astro_frontmatter(content));
    let mut astro_lines = astro_masked.as_deref().map(str::lines);

    for (idx, line) in content.lines().enumerate() {
        let client_line = astro_lines
            .as_mut()
            .and_then(Iterator::next)
            .unwrap_or(line);
        if crate::secrets::has_inline_ignore(line) {
            continue;
        }
        let line_num = idx + 1;

        if !sql_file {
            for m in public_secret_env_regex().find_iter(line) {
                let name = m.as_str();
                if is_allowlisted_public_env(name) {
                    continue;
                }
                findings.push(finding(
                    rel_path,
                    line_num,
                    "public-secret-env",
                    format!(
                        "Secret-bearing env var `{name}` is exposed through a public client prefix at {rel_path}:{line_num}"
                    ),
                    format!(
                        "Rename `{name}` so it is not prefixed with NEXT_PUBLIC_/VITE_/EXPO_PUBLIC_/REACT_APP_, and keep service-role or secret keys on the server only."
                    ),
                    Severity::Error,
                ));
            }
        }

        if (client && service_role_ref_regex().is_match(client_line))
            || (client_base && hardcoded_sb_secret_regex().is_match(client_line))
        {
            findings.push(finding(
                rel_path,
                line_num,
                "service-role-in-client",
                format!(
                    "Supabase service-role / secret credential referenced in client code at {rel_path}:{line_num}"
                ),
                "Move service-role or `sb_secret_` usage to a server route, Edge Function, or other backend. Browser code should use the anon/publishable key plus Row Level Security.".to_string(),
                Severity::Error,
            ));
        }
    }

    if is_firebase_rules_path(trimmed_path) {
        findings.extend(scan_firebase_rules(rel_path, content));
    }

    if is_supabase_migration_sql(trimmed_path)
        || (supabase_repo && is_orm_migration_sql(trimmed_path))
    {
        findings.extend(scan_sql_rls(rel_path, content, exposed_schemas));
    }

    findings
}

fn line_of_offset(text: &str, offset: usize) -> usize {
    1 + text.as_bytes()[..offset]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
}

fn any_raw_line_ignored(raw_lines: &[&str], first_line: usize, last_line: usize) -> bool {
    (first_line..=last_line).any(|line_no| {
        raw_lines
            .get(line_no.saturating_sub(1))
            .is_some_and(|l| crate::secrets::has_inline_ignore(l))
    })
}

fn scan_firebase_rules(rel_path: &str, content: &str) -> Vec<Finding> {
    let raw_lines: Vec<&str> = content.lines().collect();
    let cleaned = crate::parse::strip_comments(content, crate::lang::CommentStyle::CStyle);
    let mut findings = Vec::new();

    for caps in firebase_allow_regex().captures_iter(&cleaned) {
        let Some(m) = caps.get(0) else {
            continue;
        };
        let first_line = line_of_offset(&cleaned, m.start());
        let last_line = line_of_offset(&cleaned, m.end().saturating_sub(1));
        if any_raw_line_ignored(&raw_lines, first_line, last_line) {
            continue;
        }
        let ops = caps.name("ops").map_or("", |op| op.as_str());
        let is_write = ops.split(',').any(|op| {
            matches!(
                op.trim().to_ascii_lowercase().as_str(),
                "write" | "create" | "update" | "delete"
            )
        });
        if is_write {
            findings.push(finding(
                rel_path,
                first_line,
                "firebase-open-write",
                format!("Firebase rules allow unauthenticated writes at {rel_path}:{first_line}"),
                "Replace `if true` / `\".write\": true` with an auth condition such as `request.auth != null` and least-privilege path checks.".to_string(),
                Severity::Error,
            ));
        } else {
            findings.push(finding(
                rel_path,
                first_line,
                "firebase-open-read",
                format!("Firebase rules allow unauthenticated reads at {rel_path}:{first_line}"),
                "Confirm this data is meant to be public. Otherwise require `request.auth != null` or a tighter rule.".to_string(),
                Severity::Warning,
            ));
        }
    }

    for m in rtdb_open_write_regex().find_iter(&cleaned) {
        let first_line = line_of_offset(&cleaned, m.start());
        let last_line = line_of_offset(&cleaned, m.end().saturating_sub(1));
        if any_raw_line_ignored(&raw_lines, first_line, last_line) {
            continue;
        }
        findings.push(finding(
            rel_path,
            first_line,
            "firebase-open-write",
            format!("Firebase rules allow unauthenticated writes at {rel_path}:{first_line}"),
            "Replace `\".write\": true` with a Realtime Database auth condition such as `\"auth != null\"` and least-privilege path checks.".to_string(),
            Severity::Error,
        ));
    }

    for m in rtdb_open_read_regex().find_iter(&cleaned) {
        let first_line = line_of_offset(&cleaned, m.start());
        let last_line = line_of_offset(&cleaned, m.end().saturating_sub(1));
        if any_raw_line_ignored(&raw_lines, first_line, last_line) {
            continue;
        }
        findings.push(finding(
            rel_path,
            first_line,
            "firebase-open-read",
            format!("Firebase rules allow unauthenticated reads at {rel_path}:{first_line}"),
            "Confirm this data is meant to be public. Otherwise require `\"auth != null\"` or a tighter Realtime Database rule.".to_string(),
            Severity::Warning,
        ));
    }

    findings
}

fn match_dollar_quote_tag(bytes: &[u8], pos: usize) -> Option<&[u8]> {
    if bytes.get(pos) != Some(&b'$') {
        return None;
    }
    let next = *bytes.get(pos + 1)?;
    if next == b'$' {
        return Some(&bytes[pos..pos + 2]);
    }
    if !(next.is_ascii_alphabetic() || next == b'_') {
        return None;
    }
    let mut j = pos + 2;
    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
        j += 1;
    }
    (bytes.get(j) == Some(&b'$')).then_some(&bytes[pos..=j])
}

fn strip_sql_comments(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut dollar_tag: Option<&[u8]> = None;
    let mut block_depth: usize = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if block_depth > 0 {
            if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                block_depth += 1;
                out.push_str("  ");
                i += 2;
            } else if b == b'*' && bytes.get(i + 1) == Some(&b'/') {
                block_depth -= 1;
                out.push_str("  ");
                i += 2;
            } else if b == b'\n' {
                out.push('\n');
                i += 1;
            } else {
                let ch = sql[i..].chars().next().unwrap();
                out.push(' ');
                i += ch.len_utf8();
            }
            continue;
        }
        if let Some(tag) = dollar_tag {
            if bytes[i..].starts_with(tag) {
                out.push_str(&sql[i..i + tag.len()]);
                i += tag.len();
                dollar_tag = None;
                continue;
            }
            let ch = sql[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    out.push_str("''");
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            let ch = sql[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_double {
            if b == b'"' {
                if bytes.get(i + 1) == Some(&b'"') {
                    out.push_str("\"\"");
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            let ch = sql[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            while i < bytes.len() && bytes[i] != b'\n' {
                let ch = sql[i..].chars().next().unwrap();
                out.push(' ');
                i += ch.len_utf8();
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            block_depth = 1;
            out.push_str("  ");
            i += 2;
            continue;
        }
        if b == b'$'
            && let Some(tag) = match_dollar_quote_tag(bytes, i)
        {
            out.push_str(&sql[i..i + tag.len()]);
            i += tag.len();
            dollar_tag = Some(tag);
            continue;
        }
        if b == b'\'' {
            in_single = true;
        } else if b == b'"' {
            in_double = true;
        }
        let ch = sql[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn push_sql_stmt<'a>(out: &mut Vec<(&'a str, usize, usize)>, raw: &'a str, start_line: usize) {
    let trimmed_start = raw.trim_start();
    if trimmed_start.is_empty() {
        return;
    }
    let leading_len = raw.len() - trimmed_start.len();
    let first_line = start_line + raw[..leading_len].bytes().filter(|&b| b == b'\n').count();
    let trimmed = trimmed_start.trim_end();
    let last_line = first_line + trimmed.bytes().filter(|&b| b == b'\n').count();
    out.push((trimmed, first_line, last_line));
}

fn split_sql_statements(cleaned: &str) -> Vec<(&str, usize, usize)> {
    let bytes = cleaned.as_bytes();
    let mut out = Vec::new();
    let mut stmt_start = 0;
    let mut stmt_start_line = 1usize;
    let mut line = 1usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut dollar_tag: Option<&[u8]> = None;
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if let Some(tag) = dollar_tag {
            if bytes[i..].starts_with(tag) {
                i += tag.len();
                dollar_tag = None;
                continue;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                if bytes.get(i + 1) == Some(&b'"') {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        if b == b'$'
            && let Some(tag) = match_dollar_quote_tag(bytes, i)
        {
            i += tag.len();
            dollar_tag = Some(tag);
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b';' => {
                push_sql_stmt(&mut out, &cleaned[stmt_start..i], stmt_start_line);
                stmt_start = i + 1;
                stmt_start_line = line;
            }
            _ => {}
        }
        i += 1;
    }
    if stmt_start < cleaned.len() {
        push_sql_stmt(&mut out, &cleaned[stmt_start..], stmt_start_line);
    }
    out
}

fn normalize_sql_table_name(raw: &str) -> String {
    raw.split('.')
        .map(|seg| seg.trim().trim_matches('"').to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(".")
}

fn table_names_match(created: &str, enabled: &str) -> bool {
    created == enabled
        || created.strip_prefix("public.") == Some(enabled)
        || enabled.strip_prefix("public.") == Some(created)
}

fn is_exposed_sql_table(name: &str, exposed_schemas: &[String]) -> bool {
    match name.split_once('.') {
        None => true,
        Some((schema, _)) => exposed_schemas
            .iter()
            .any(|exposed| exposed.eq_ignore_ascii_case(schema)),
    }
}

fn scan_sql_rls(rel_path: &str, content: &str, exposed_schemas: &[String]) -> Vec<Finding> {
    let raw_lines: Vec<&str> = content.lines().collect();
    let cleaned = strip_sql_comments(content);
    let statements = split_sql_statements(&cleaned);

    let mut findings = Vec::new();
    let mut enabled_tables: Vec<String> = Vec::new();
    let mut creates: Vec<(usize, String)> = Vec::new();

    for (stmt, first_line, last_line) in statements {
        let ignored = any_raw_line_ignored(&raw_lines, first_line, last_line);

        if let Some(caps) = alter_table_enable_rls_regex().captures(stmt)
            && let Some(name) = caps.name("name")
        {
            enabled_tables.push(normalize_sql_table_name(name.as_str()));
        }

        if !ignored && let Some(m) = rls_disable_regex().find(stmt) {
            let line = first_line + stmt[..m.start()].bytes().filter(|&b| b == b'\n').count();
            findings.push(finding(
                rel_path,
                line,
                "rls-disabled",
                format!("Row Level Security is disabled in {rel_path}:{line}"),
                "Keep RLS enabled on exposed tables and write policies for `anon` / `authenticated`. Only disable RLS with a reviewed, documented exception.".to_string(),
                Severity::Error,
            ));
        }

        if !ignored
            && let Some(caps) = create_table_regex().captures(stmt)
            && let Some(m) = caps.get(0)
        {
            let line = first_line + stmt[..m.start()].bytes().filter(|&b| b == b'\n').count();
            let name = caps
                .name("name")
                .map(|n| normalize_sql_table_name(n.as_str()))
                .unwrap_or_else(|| "table".to_string());
            creates.push((line, name));
        }
    }

    for (line, name) in creates {
        if !is_exposed_sql_table(&name, exposed_schemas)
            || enabled_tables
                .iter()
                .any(|enabled| table_names_match(&name, enabled))
        {
            continue;
        }
        findings.push(finding(
            rel_path,
            line,
            &format!("table-without-rls:{name}"),
            format!(
                "Table `{name}` is created without ENABLE ROW LEVEL SECURITY in {rel_path}:{line}"
            ),
            format!(
                "Add `ALTER TABLE {name} ENABLE ROW LEVEL SECURITY;` and explicit policies before exposing the table through the Supabase client."
            ),
            Severity::Warning,
        ));
    }
    findings
}

fn finding(
    rel_path: &str,
    line: usize,
    symbol: &str,
    message: String,
    fix: String,
    severity: Severity,
) -> Finding {
    Finding {
        code: RULE_CODE.to_string(),
        check: CHECK_NAME.to_string(),
        severity,
        language: None,
        file: rel_path.to_string(),
        line: Some(line),
        symbol: Some(symbol.to_string()),
        message,
        fix,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_public_secret_env_and_client_service_role() {
        let content = r#"
"use client";
const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
const anon = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
const leaked = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;
const admin = process.env.SUPABASE_SERVICE_ROLE_KEY;
"#;
        let findings = scan_exposure("src/lib/supabase.ts", content, false);
        assert!(
            findings.iter().any(|f| f.symbol.as_deref() == Some("public-secret-env")),
            "{findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.symbol.as_deref() == Some("service-role-in-client")),
            "{findings:?}"
        );
        assert!(
            !findings.iter().any(|f| f.message.contains("ANON_KEY")),
            "anon key must stay allowed: {findings:?}"
        );
        let firebase = scan_exposure(
            "src/lib/firebase.ts",
            "const url = process.env.NEXT_PUBLIC_FIREBASE_DATABASE_URL;\n",
            false,
        );
        assert!(
            firebase
                .iter()
                .all(|f| f.symbol.as_deref() != Some("public-secret-env")),
            "Firebase database URLs are public endpoints: {firebase:?}"
        );
    }

    #[test]
    fn ignores_service_role_in_server_routes() {
        let content = "const key = process.env.SUPABASE_SERVICE_ROLE_KEY;\n";
        let findings = scan_exposure("app/api-v2/admin/route.tsx", content, false);
        assert!(
            findings
                .iter()
                .all(|f| f.symbol.as_deref() != Some("service-role-in-client")),
            "{findings:?}"
        );
        let pages = "export const getStaticProps = async () => ({ props: {} });\nconst key = process.env.SUPABASE_SERVICE_ROLE_KEY;\n";
        assert!(
            scan_exposure("pages/tickets.tsx", pages, false)
                .iter()
                .all(|f| f.symbol.as_deref() != Some("service-role-in-client")),
            "Pages Router data functions run on the server"
        );
    }

    #[test]
    fn client_boundary_catches_login_page_and_ignores_node_and_use_server() {
        let key_line = "const key = process.env.SUPABASE_SERVICE_ROLE_KEY;\n";
        let login = scan_exposure("src/components/LoginPage.tsx", key_line, false);
        assert!(
            login
                .iter()
                .any(|f| f.symbol.as_deref() == Some("service-role-in-client")),
            "LoginPage.tsx must not be skipped as page.tsx: {login:?}"
        );
        let layout = scan_exposure("src/DashboardLayout.tsx", key_line, false);
        assert!(
            layout
                .iter()
                .any(|f| f.symbol.as_deref() == Some("service-role-in-client")),
            "DashboardLayout.tsx must not be skipped as layout.tsx: {layout:?}"
        );

        assert!(
            scan_exposure("src/db.ts", key_line, false).is_empty(),
            "Node backend src/db.ts must not be treated as client code"
        );
        let server_action = format!("\"use server\";\n{key_line}");
        assert!(
            scan_exposure("src/components/Action.tsx", &server_action, false).is_empty(),
            "use server files must be excluded"
        );

        // Allowlisted env var on same line must not skip service_role or another leaked var.
        let same_line = "const cfg = { db: process.env.NEXT_PUBLIC_FIREBASE_DATABASE_URL, key: process.env.SUPABASE_SERVICE_ROLE_KEY };\n";
        let same_line_findings = scan_exposure("src/components/Cfg.tsx", same_line, false);
        assert_eq!(same_line_findings.len(), 1, "{same_line_findings:?}");
        assert_eq!(
            same_line_findings[0].symbol.as_deref(),
            Some("service-role-in-client")
        );

        // Bracket access, destructuring, and hardcoded sb_secret_ (even with getStaticProps).
        let sb_secret = format!("sb_secret_{}", "abcdefghijklmnop");
        let variants = [
            "const a = process.env[\"SUPABASE_SERVICE_ROLE_KEY\"];".to_string(),
            "const { SUPABASE_SERVICE_KEY } = process.env;".to_string(),
            "const c = process.env.SUPABASE_SECRET_KEY;".to_string(),
        ]
        .join("\n");
        let variant_findings = scan_exposure("src/hooks/useAdmin.ts", &variants, false);
        assert_eq!(variant_findings.len(), 3, "{variant_findings:?}");

        let pages_with_sb = format!(
            "export async function getStaticProps() {{ return {{ props: {{}} }}; }}\nconst k = \"{sb_secret}\";\n"
        );
        let sb_findings = scan_exposure("pages/tickets.tsx", &pages_with_sb, false);
        assert_eq!(sb_findings.len(), 1, "{sb_findings:?}");

        let mapbox = scan_exposure(
            "src/components/Map.tsx",
            "const token = process.env.NEXT_PUBLIC_MAPBOX_ACCESS_TOKEN;\n",
            false,
        );
        assert!(mapbox.is_empty(), "Mapbox public token is allowed: {mapbox:?}");
    }

    #[test]
    fn warns_on_supabase_tables_without_rls() {
        let sql = "CREATE TABLE public.notes (\n  id uuid primary key\n);\n";
        let findings = scan_exposure("supabase/migrations/001.sql", sql, true);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Warning);
        assert!(findings[0].symbol.as_deref().unwrap().starts_with("table-without-rls:"));

        let secured = format!("{sql}ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;\n");
        assert!(scan_exposure("supabase/migrations/001.sql", &secured, true).is_empty());

        let mixed = "CREATE TABLE public.notes (id uuid);\nALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;\nCREATE TABLE public.secrets (id uuid);\n";
        let findings = scan_exposure("supabase/migrations/002.sql", mixed, true);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].symbol.as_deref().unwrap().contains("secrets"));
    }

    #[test]
    fn sql_rls_handles_comments_multiline_exact_identifiers_and_multiple_disables() {
        let sql = [
            "-- CREATE TABLE public.commented_out (id uuid);",
            "/* ALTER TABLE public.user ENABLE ROW LEVEL SECURITY; */",
            "CREATE",
            "TABLE \"public\".\"notes\" (id uuid);",
            "ALTER TABLE public.notes",
            "  ENABLE ROW LEVEL SECURITY;",
            "CREATE TABLE public.user (id uuid);",
            "ALTER TABLE public.user_profiles ENABLE ROW LEVEL SECURITY;",
            "ALTER TABLE public.a",
            "  DISABLE ROW LEVEL SECURITY;",
            "ALTER TABLE public.b DISABLE ROW LEVEL SECURITY;",
        ]
        .join("\n");

        // Scans supabase/migrations even when supabase_repo is false.
        let findings = scan_exposure("supabase/migrations/003.sql", &sql, false);
        let symbols: Vec<_> = findings
            .iter()
            .map(|f| (f.symbol.as_deref().unwrap_or(""), f.line.unwrap_or(0)))
            .collect();
        assert_eq!(
            symbols,
            vec![
                ("rls-disabled", 10),
                ("rls-disabled", 11),
                ("table-without-rls:public.user", 7),
            ],
            "findings: {findings:?}"
        );
    }

    #[test]
    fn flags_open_firebase_write_rules() {
        let rules = "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /{document=**} {\n      allow read, write: if true;\n    }\n  }\n}\n";
        let findings = scan_exposure("firestore.rules", rules, false);
        assert!(
            findings
                .iter()
                .any(|f| f.symbol.as_deref() == Some("firebase-open-write")
                    && f.severity == Severity::Error),
            "{findings:?}"
        );

        let advanced = [
            "// allow write: if true;",
            "/* allow delete: if true; */",
            "allow create:",
            "  if true;",
            "allow write: if true && request.auth != null;",
            "allow write;",
            "allow list: if true;",
        ]
        .join("\n");
        let adv_findings = scan_exposure("firestore.rules", &advanced, false);
        let adv_syms: Vec<_> = adv_findings
            .iter()
            .map(|f| (f.symbol.as_deref().unwrap_or(""), f.line.unwrap_or(0)))
            .collect();
        assert_eq!(
            adv_syms,
            vec![
                ("firebase-open-write", 3),
                ("firebase-open-write", 6),
                ("firebase-open-read", 7),
            ],
            "findings: {adv_findings:?}"
        );

        let rtdb = r#"{ "rules": { ".write": "true", ".read": "true && auth != null" } }"#;
        let rtdb_findings = scan_exposure("database.rules.json", rtdb, false);
        assert_eq!(rtdb_findings.len(), 1, "{rtdb_findings:?}");
        assert_eq!(
            rtdb_findings[0].symbol.as_deref(),
            Some("firebase-open-write")
        );
    }

    #[test]
    fn detects_supabase_in_root_and_monorepo_but_skips_node_modules() {
        let base = std::env::temp_dir().join(format!(
            "hawk_supabase_detect_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);

        // Only inside node_modules -> must return false.
        let nm_pkg = base.join("node_modules/@supabase/supabase-js");
        fs::create_dir_all(&nm_pkg).unwrap();
        fs::write(nm_pkg.join("package.json"), r#"{"name":"@supabase/supabase-js"}"#).unwrap();
        assert!(!repo_looks_like_supabase(&base));

        // Monorepo subproject at depth 2 -> must return true.
        let sub_app = base.join("apps/web");
        fs::create_dir_all(&sub_app).unwrap();
        fs::write(
            sub_app.join("package.json"),
            r#"{"dependencies":{"@supabase/supabase-js":"^2.0.0"}}"#,
        )
        .unwrap();
        assert!(repo_looks_like_supabase(&base));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn skips_e2e_stories_and_go_py_test_paths_for_client_exposure() {
        let content =
            "window.localStorage.setItem('k', 'v');\nconst key = process.env.SUPABASE_SERVICE_ROLE_KEY;\n";
        for test_path in [
            "apps/mobile/e2e/dev-kit.ts",
            "src/components/Card.stories.tsx",
            "src/components/helper_test.ts",
            "src/components/test_helper.ts",
            "playwright/setup.ts",
            "cypress/support/admin.ts",
        ] {
            let findings = scan_exposure(test_path, content, false);
            assert!(
                findings.is_empty(),
                "expected no client exposure findings for `{test_path}`: {findings:?}"
            );
        }
    }

    #[test]
    fn scopes_table_without_rls_to_exposed_schemas_and_reads_supabase_config() {
        let sql = [
            "CREATE TABLE private.audit_log (id uuid);",
            "CREATE TABLE internal.jobs (id uuid);",
            "CREATE TABLE auth.sessions (id uuid);",
            "CREATE TABLE extensions.metrics (id uuid);",
            "CREATE TABLE public.orders (id uuid);",
            "CREATE TABLE invoices (id uuid);",
            "CREATE TABLE custom_api.widgets (id uuid);",
            "ALTER TABLE private.audit_log DISABLE ROW LEVEL SECURITY;",
        ]
        .join("\n");

        // Default exposed schemas = ["public"]: only public.orders, unqualified invoices, and rls-disabled fire.
        let default_findings = scan_exposure("supabase/migrations/010.sql", &sql, true);
        let default_syms: Vec<_> = default_findings
            .iter()
            .map(|f| (f.symbol.as_deref().unwrap_or(""), f.severity))
            .collect();
        assert_eq!(
            default_syms,
            vec![
                ("rls-disabled", Severity::Error),
                ("table-without-rls:public.orders", Severity::Warning),
                ("table-without-rls:invoices", Severity::Warning),
            ],
            "default findings: {default_findings:?}"
        );

        // Reading supabase/config.toml picks up custom_api and flags custom_api.widgets too.
        let base = std::env::temp_dir().join(format!(
            "hawk_supabase_schemas_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        assert_eq!(supabase_exposed_schemas(&base), vec!["public"]);

        let cfg_dir = base.join("apps/web/supabase");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::write(
            cfg_dir.join("config.toml"),
            "[api]\nschemas = [\"public\", \"custom_api\"]\n",
        )
        .unwrap();
        let ctx = detect_supabase_context(&base);
        assert_eq!(
            ctx,
            SupabaseContext {
                is_supabase: true,
                exposed_schemas: vec!["public".to_string(), "custom_api".to_string()],
            }
        );
        let schemas = supabase_exposed_schemas(&base);
        assert_eq!(schemas, vec!["public", "custom_api"]);

        let custom_findings =
            scan_exposure_with_schemas("supabase/migrations/010.sql", &sql, true, &schemas);
        let custom_syms: Vec<_> = custom_findings
            .iter()
            .map(|f| f.symbol.as_deref().unwrap_or(""))
            .collect();
        assert_eq!(
            custom_syms,
            vec![
                "rls-disabled",
                "table-without-rls:public.orders",
                "table-without-rls:invoices",
                "table-without-rls:custom_api.widgets",
            ],
            "custom schema findings: {custom_findings:?}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn allows_astro_server_frontmatter_but_catches_client_script_and_public_env() {
        let astro = [
            "---",
            "const admin = process.env.SUPABASE_SERVICE_ROLE_KEY;",
            "const leaked = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;",
            "---",
            "<html>",
            "  <script>",
            "    const browserKey = import.meta.env.SUPABASE_SERVICE_ROLE_KEY;",
            "  </script>",
            "</html>",
        ]
        .join("\n");

        let findings = scan_exposure("src/pages/admin.astro", &astro, false);
        let summary: Vec<_> = findings
            .iter()
            .map(|f| (f.symbol.as_deref().unwrap_or(""), f.line.unwrap_or(0)))
            .collect();
        assert_eq!(
            summary,
            vec![("public-secret-env", 3), ("service-role-in-client", 7)],
            "findings: {findings:?}"
        );
    }

    #[test]
    fn uses_rtdb_auth_condition_in_database_rules_fix_prompts() {
        let rtdb = r#"{ "rules": { ".write": true, ".read": true } }"#;
        let findings = scan_exposure("database.rules.json", rtdb, false);
        assert_eq!(findings.len(), 2, "{findings:?}");

        let write = findings
            .iter()
            .find(|f| f.symbol.as_deref() == Some("firebase-open-write"))
            .expect("expected firebase-open-write");
        assert!(write.fix.contains("\"auth != null\""), "fix: {}", write.fix);
        assert!(!write.fix.contains("request.auth"), "fix: {}", write.fix);

        let read = findings
            .iter()
            .find(|f| f.symbol.as_deref() == Some("firebase-open-read"))
            .expect("expected firebase-open-read");
        assert!(read.fix.contains("\"auth != null\""), "fix: {}", read.fix);
        assert!(!read.fix.contains("request.auth"), "fix: {}", read.fix);

        let firestore = "allow read, write: if true;\n";
        let fs_findings = scan_exposure("firestore.rules", firestore, false);
        assert_eq!(fs_findings.len(), 1, "{fs_findings:?}");
        assert!(
            fs_findings[0].fix.contains("request.auth != null"),
            "fix: {}",
            fs_findings[0].fix
        );
    }

    #[test]
    fn sql_rls_handles_dollar_quoted_blocks_and_anchors_create_table() {
        let dollar_sql = [
            "DO $$ BEGIN RAISE NOTICE 'it''s ready'; END $$;",
            "CREATE TABLE public.orders (id int);",
            "SELECT $$it's ready;$$;",
            "CREATE FUNCTION demo() RETURNS void AS $fn$ SELECT 'don''t break'; $fn$ LANGUAGE sql;",
            "CREATE TABLE public.items (id int);",
        ]
        .join("\n");
        let findings = scan_exposure("supabase/migrations/020.sql", &dollar_sql, true);
        let syms: Vec<_> = findings
            .iter()
            .map(|f| (f.symbol.as_deref().unwrap_or(""), f.line.unwrap_or(0)))
            .collect();
        assert_eq!(
            syms,
            vec![
                ("table-without-rls:public.orders", 2),
                ("table-without-rls:public.items", 5),
            ],
            "dollar-quoted SQL findings: {findings:?}"
        );

        let policy_and_comment = [
            r#"CREATE POLICY "users can create table rows" ON public.items FOR SELECT USING (true);"#,
            "COMMENT ON TABLE public.items IS 'Create table summary';",
        ]
        .join("\n");
        let fp_findings = scan_exposure("supabase/migrations/021.sql", &policy_and_comment, true);
        assert!(
            fp_findings.is_empty(),
            "policy/comment text must not trigger table-without-rls: {fp_findings:?}"
        );
    }
}
