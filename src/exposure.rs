use crate::report::{Finding, Severity};
use regex::Regex;
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;
use walkdir::WalkDir;

pub const RULE_CODE: &str = "KEEN011";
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

fn drop_table_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?is)^\s*DROP\s+TABLE\b").expect("drop table regex must compile")
    })
}

fn truncate_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?is)^\s*TRUNCATE\s+(?:TABLE\b|["`\[A-Za-z_])"#)
            .expect("truncate regex must compile")
    })
}

fn alter_table_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?is)^\s*ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?P<name>[^\s(,;]+(?:\s*\.\s*[^\s(,;]+)*)",
        )
        .expect("alter table regex must compile")
    })
}

fn drop_column_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?is)\bDROP\s+COLUMN(?:\s+IF\s+EXISTS)?(?:\s+(?P<col>[^\s,;]+))?")
            .expect("drop column regex must compile")
    })
}

fn delete_from_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?is)^\s*DELETE\s+FROM\b").expect("delete from regex must compile")
    })
}

fn where_clause_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\bWHERE\b").expect("where clause regex must compile"))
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

fn is_example_path(trimmed_lower: &str) -> bool {
    trimmed_lower.starts_with("example/")
        || trimmed_lower.starts_with("examples/")
        || trimmed_lower.contains("/example/")
        || trimmed_lower.contains("/examples/")
}

fn is_rollback_migration_filename(base: &str) -> bool {
    base == "down.sql"
        || base.ends_with(".down.sql")
        || base.starts_with("rollback")
        || base.ends_with(".rollback.sql")
        || base.ends_with("_rollback.sql")
        || base.ends_with("-rollback.sql")
        || (base.starts_with('v')
            && base.as_bytes().get(1).is_some_and(u8::is_ascii_digit)
            && base.contains("__rollback"))
}

/// True when `rel_path` is a forward SQL migration file (excluding down/rollback
/// migrations, test/fixture paths, and examples).
pub fn is_sql_migration_path(rel_path: &str) -> bool {
    let p = rel_path.replace('\\', "/").to_ascii_lowercase();
    let p = p.trim_start_matches("./");
    if !p.ends_with(".sql") || crate::secrets::is_test_fixture_path(p) || is_example_path(p) {
        return false;
    }
    let base = p.rsplit('/').next().unwrap_or(p);
    if is_rollback_migration_filename(base) {
        return false;
    }
    p.starts_with("migrations/")
        || p.contains("/migrations/")
        || p.starts_with("drizzle/")
        || p.contains("/drizzle/")
        || p.starts_with("db/migrate/")
        || p.contains("/db/migrate/")
        || p.starts_with("flyway/")
        || p.contains("/flyway/")
        || p.starts_with("alembic/")
        || p.contains("/alembic/")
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

fn is_pages_router_path(trimmed_path: &str) -> bool {
    if is_server_only_path(trimmed_path) {
        return false;
    }
    let Some((parent, _)) = trimmed_path.rsplit_once('/') else {
        return false;
    };
    let segs: Vec<&str> = parent.split('/').collect();
    let Some(idx) = segs.iter().position(|&s| s == "pages") else {
        return false;
    };
    !segs[..idx].iter().any(|s| {
        matches!(
            *s,
            "components"
                | "app"
                | "hooks"
                | "client"
                | "browser"
                | "views"
                | "screens"
                | "lib"
                | "utils"
        )
    })
}

#[derive(Default)]
struct DelimDepth {
    paren: usize,
    bracket: usize,
    brace: usize,
}

impl DelimDepth {
    fn is_zero(&self) -> bool {
        self.paren == 0 && self.bracket == 0 && self.brace == 0
    }

    fn step(&mut self, b: u8) {
        match b {
            b'(' => self.paren += 1,
            b')' => self.paren = self.paren.saturating_sub(1),
            b'[' => self.bracket += 1,
            b']' => self.bracket = self.bracket.saturating_sub(1),
            b'{' => self.brace += 1,
            b'}' => self.brace = self.brace.saturating_sub(1),
            _ => {}
        }
    }
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn find_matching_delim(bytes: &[u8], open_idx: usize, open: u8, close: u8) -> Option<usize> {
    let mut depth = 0usize;
    for (i, &b) in bytes.iter().enumerate().skip(open_idx) {
        if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return Some(i + 1);
            }
        }
    }
    None
}

fn skip_balanced_angle(bytes: &[u8], open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (i, &b) in bytes.iter().enumerate().skip(open_idx) {
        if b == b'<' {
            depth += 1;
        } else if b == b'>' && (i == 0 || bytes[i - 1] != b'=') {
            depth -= 1;
            if depth == 0 {
                return Some(i + 1);
            }
        }
    }
    None
}

fn scan_expr_end(bytes: &[u8], start: usize) -> usize {
    let mut depth = DelimDepth::default();
    for (i, &b) in bytes.iter().enumerate().skip(start) {
        if depth.is_zero() && (b == b';' || b == b'\n') {
            return if b == b';' { i + 1 } else { i };
        }
        depth.step(b);
    }
    bytes.len()
}

fn find_pages_export_end(stripped: &str, match_start: usize, match_end: usize) -> Option<usize> {
    let bytes = stripped.as_bytes();
    if stripped[match_start..match_end].contains("function") {
        let mut i = skip_ws(bytes, match_end);
        if bytes.get(i) == Some(&b'<') {
            i = skip_balanced_angle(bytes, i)?;
            i = skip_ws(bytes, i);
        }
        if bytes.get(i) != Some(&b'(') {
            return None;
        }
        i = find_matching_delim(bytes, i, b'(', b')')?;

        let mut saw_colon = false;
        let mut angle = 0usize;
        let mut depth = DelimDepth::default();
        while i < bytes.len() {
            let b = bytes[i];
            if angle == 0 && depth.is_zero() {
                match b {
                    b':' => saw_colon = true,
                    b';' => return Some(i + 1),
                    b'{' => {
                        let end = find_matching_delim(bytes, i, b'{', b'}')?;
                        // Inline object return types (`: { props: Props } { ... }`) precede another `{`, `|`, `&`, or `[`.
                        if saw_colon {
                            let next = skip_ws(bytes, end);
                            if matches!(bytes.get(next), Some(b'{' | b'|' | b'&' | b'[')) {
                                i = next;
                                continue;
                            }
                        }
                        return Some(end);
                    }
                    _ => {}
                }
            }
            if b == b'<' {
                angle += 1;
            } else if b == b'>' && (i == 0 || bytes[i - 1] != b'=') {
                angle = angle.saturating_sub(1);
            } else {
                depth.step(b);
            }
            i += 1;
        }
        return None;
    }

    let mut i = match_end;
    let mut depth = DelimDepth::default();
    let mut init_start = None;
    while i < bytes.len() {
        let b = bytes[i];
        if depth.is_zero() {
            if b == b';' {
                return Some(i + 1);
            }
            if b == b'='
                && bytes.get(i + 1) != Some(&b'=')
                && bytes.get(i + 1) != Some(&b'>')
                && !matches!(
                    i.checked_sub(1).and_then(|p| bytes.get(p)),
                    Some(b'!' | b'<' | b'>' | b'=')
                )
            {
                init_start = Some(i + 1);
                break;
            }
        }
        depth.step(b);
        i += 1;
    }

    let mut i = init_start?;
    let mut saw_token = false;
    while i < bytes.len() {
        let b = bytes[i];
        if depth.is_zero() {
            if b == b'=' && bytes.get(i + 1) == Some(&b'>') {
                let body_start = skip_ws(bytes, i + 2);
                return match bytes.get(body_start) {
                    Some(b'{') => find_matching_delim(bytes, body_start, b'{', b'}'),
                    Some(_) => Some(scan_expr_end(bytes, body_start)),
                    None => Some(bytes.len()),
                };
            }
            if b == b';' {
                return Some(i + 1);
            }
            if b == b'\n' && saw_token {
                let next = skip_ws(bytes, i + 1);
                if !bytes[next..].starts_with(b"=>") {
                    return Some(i);
                }
                i = next;
                continue;
            }
        }
        if !b.is_ascii_whitespace() {
            saw_token = true;
        }
        depth.step(b);
        i += 1;
    }
    Some(bytes.len())
}

/// Replace non-newline characters inside Next.js Pages Router `getStaticProps` /
/// `getServerSideProps` exports with spaces so line numbers stay aligned while
/// component code in the same file remains scanned for service-role env vars.
fn mask_pages_server_exports(content: &str) -> String {
    let stripped = crate::parse::strip_comments_and_strings(content, crate::lang::CommentStyle::CStyle);
    if stripped.len() != content.len() {
        return content.to_string();
    }

    let mut out = String::with_capacity(content.len());
    let mut cursor = 0usize;
    for m in pages_server_export_regex().find_iter(&stripped) {
        let start = m.start();
        if start < cursor {
            continue;
        }
        let Some(end) = find_pages_export_end(&stripped, start, m.end()) else {
            continue;
        };
        if !content.is_char_boundary(start) || !content.is_char_boundary(end) {
            continue;
        }
        out.push_str(&content[cursor..start]);
        for ch in content[start..end].chars() {
            if matches!(ch, '\n' | '\r') {
                out.push(ch);
            } else {
                out.push(' ');
            }
        }
        cursor = end;
    }
    if cursor == 0 {
        return content.to_string();
    }
    out.push_str(&content[cursor..]);
    out
}

/// Scan a file for backend exposure mistakes common in AI-built apps (KEEN011).
pub fn scan_exposure(rel_path: &str, content: &str, supabase_repo: bool) -> Vec<Finding> {
    scan_exposure_with_schemas(rel_path, content, supabase_repo, &["public".to_string()])
}

/// Scan a file for backend exposure mistakes (KEEN011), scoping `table-without-rls`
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
    let example_path = is_example_path(trimmed_path);
    let has_use_server = content.contains("\"use server\"") || content.contains("'use server'");
    let has_use_client = content.contains("\"use client\"") || content.contains("'use client'");
    let mask_pages_exports = is_pages_router_path(trimmed_path)
        && !has_use_client
        && pages_server_export_regex().is_match(content);

    let client_candidate = !test_path
        && !has_use_server
        && !is_server_only_path(trimmed_path)
        && (has_use_client
            || is_client_code_path(trimmed_path)
            || is_src_client_module(trimmed_path, content));
    let check_service_role = client_candidate && (!example_path || has_use_client);
    let check_sb_secret = client_candidate;
    let sql_file = is_sql_path(trimmed_path);
    let astro_masked = trimmed_path
        .ends_with(".astro")
        .then(|| mask_astro_frontmatter(content));
    let astro_base = astro_masked.as_deref().unwrap_or(content);
    let pages_masked = mask_pages_exports.then(|| mask_pages_server_exports(astro_base));
    let mut astro_lines = astro_masked.as_deref().map(str::lines);
    let mut pages_lines = pages_masked.as_deref().map(str::lines);

    for (idx, line) in content.lines().enumerate() {
        let astro_line = astro_lines
            .as_mut()
            .and_then(Iterator::next)
            .unwrap_or(line);
        let service_role_line = pages_lines
            .as_mut()
            .and_then(Iterator::next)
            .unwrap_or(astro_line);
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

        let has_sb_secret = check_sb_secret
            && hardcoded_sb_secret_regex().find_iter(astro_line).any(|m| {
                !example_path || has_use_client || !crate::secrets::has_placeholder(m.as_str())
            });
        if (check_service_role && service_role_ref_regex().is_match(service_role_line))
            || has_sb_secret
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
    let sql = sql.strip_prefix('\u{feff}').unwrap_or(sql);
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut in_bracket = false;
    let mut array_depth: usize = 0;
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
        if in_backtick {
            if b == b'`' {
                if bytes.get(i + 1) == Some(&b'`') {
                    out.push_str("``");
                    i += 2;
                    continue;
                }
                in_backtick = false;
            }
            let ch = sql[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_bracket {
            if b == b']' {
                if bytes.get(i + 1) == Some(&b']') {
                    out.push_str("]]");
                    i += 2;
                    continue;
                }
                in_bracket = false;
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
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'`' => in_backtick = true,
            b'[' => {
                if array_depth > 0 || is_preceded_by_array_kw(out.as_bytes(), out.len()) {
                    array_depth += 1;
                } else if is_bracket_identifier_start(out.as_bytes(), out.len(), array_depth) {
                    in_bracket = true;
                }
            }
            b']' => array_depth = array_depth.saturating_sub(1),
            _ => {}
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
    let mut in_backtick = false;
    let mut in_bracket = false;
    let mut array_depth: usize = 0;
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
        if in_backtick {
            if b == b'`' {
                if bytes.get(i + 1) == Some(&b'`') {
                    i += 2;
                    continue;
                }
                in_backtick = false;
            }
            i += 1;
            continue;
        }
        if in_bracket {
            if b == b']' {
                if bytes.get(i + 1) == Some(&b']') {
                    i += 2;
                    continue;
                }
                in_bracket = false;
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
            b'`' => in_backtick = true,
            b'[' => {
                if array_depth > 0 || is_preceded_by_array_kw(bytes, i) {
                    array_depth += 1;
                } else if is_bracket_identifier_start(bytes, i, array_depth) {
                    in_bracket = true;
                }
            }
            b']' => array_depth = array_depth.saturating_sub(1),
            b';' => {
                push_sql_stmt(&mut out, &cleaned[stmt_start..i], stmt_start_line);
                stmt_start = i + 1;
                stmt_start_line = line;
                array_depth = 0;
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

fn push_masked_bytes(out: &mut String, ch: char, fill: char) {
    if ch == '\n' {
        out.push('\n');
    } else {
        for _ in 0..ch.len_utf8() {
            out.push(fill);
        }
    }
}

fn mask_delimited(
    stmt: &str,
    bytes: &[u8],
    i: &mut usize,
    close: u8,
    fill: char,
    doubled_escape: bool,
    out: &mut String,
) {
    out.push(bytes[*i] as char);
    *i += 1;
    while *i < bytes.len() {
        if bytes[*i] == close {
            if doubled_escape && bytes.get(*i + 1) == Some(&close) {
                out.push(fill);
                out.push(fill);
                *i += 2;
                continue;
            }
            out.push(close as char);
            *i += 1;
            return;
        }
        let ch = stmt[*i..].chars().next().unwrap();
        push_masked_bytes(out, ch, fill);
        *i += ch.len_utf8();
    }
}

fn is_preceded_by_array_kw(bytes: &[u8], pos: usize) -> bool {
    let mut end = pos;
    while end > 0 && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    end >= 5
        && bytes[end - 5..end].eq_ignore_ascii_case(b"ARRAY")
        && (end == 5 || !(bytes[end - 6].is_ascii_alphanumeric() || bytes[end - 6] == b'_'))
}

fn is_bracket_identifier_start(bytes: &[u8], pos: usize, array_depth: usize) -> bool {
    if array_depth > 0 || is_preceded_by_array_kw(bytes, pos) {
        return false;
    }
    !(pos > 0
        && matches!(
            bytes[pos - 1],
            b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'_' | b')' | b']' | b'"' | b'`'
        ))
}

/// Mask SQL string literals, dollar-quoted bodies, and quoted/bracketed identifiers while
/// preserving exact byte length and newline positions so masked regex offsets slice `stmt`.
fn mask_sql_literals(stmt: &str) -> String {
    let bytes = stmt.as_bytes();
    let mut out = String::with_capacity(stmt.len());
    let mut i = 0;
    let mut array_depth: usize = 0;

    while i < bytes.len() {
        if bytes[i] == b'$'
            && let Some(tag) = match_dollar_quote_tag(bytes, i)
        {
            out.push_str(&stmt[i..i + tag.len()]);
            i += tag.len();
            while i < bytes.len() {
                if bytes[i..].starts_with(tag) {
                    out.push_str(&stmt[i..i + tag.len()]);
                    i += tag.len();
                    break;
                }
                let ch = stmt[i..].chars().next().unwrap();
                push_masked_bytes(&mut out, ch, ' ');
                i += ch.len_utf8();
            }
            continue;
        }
        match bytes[i] {
            b'\'' => mask_delimited(stmt, bytes, &mut i, b'\'', ' ', true, &mut out),
            b'"' => mask_delimited(stmt, bytes, &mut i, b'"', 'x', true, &mut out),
            b'`' => mask_delimited(stmt, bytes, &mut i, b'`', 'x', true, &mut out),
            b'[' => {
                if array_depth > 0 || is_preceded_by_array_kw(bytes, i) {
                    array_depth += 1;
                    out.push('[');
                    i += 1;
                } else if is_bracket_identifier_start(bytes, i, array_depth) {
                    mask_delimited(stmt, bytes, &mut i, b']', 'x', true, &mut out);
                } else {
                    out.push('[');
                    i += 1;
                }
            }
            b']' => {
                array_depth = array_depth.saturating_sub(1);
                out.push(']');
                i += 1;
            }
            _ => {
                let ch = stmt[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }

    out
}

fn range_in_scope(added_lines: Option<&BTreeSet<usize>>, start: usize, end: usize) -> bool {
    added_lines.is_none_or(|set| (start..=end).any(|line| set.contains(&line)))
}

fn collapse_sql_ws(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DestructiveKind {
    DropTable,
    Truncate,
    DropColumn,
    UnguardedDelete,
}

struct DestructiveOp {
    kind: DestructiveKind,
    start_line: usize,
    end_line: usize,
    key: String,
}

fn extract_destructive_ops(content: &str) -> Vec<DestructiveOp> {
    let raw_lines: Vec<&str> = content.lines().collect();
    let cleaned = strip_sql_comments(content);
    let statements = split_sql_statements(&cleaned);
    let mut ops = Vec::new();

    for (stmt, first_line, last_line) in statements {
        let masked = mask_sql_literals(stmt);
        if drop_table_regex().is_match(&masked) {
            if !any_raw_line_ignored(&raw_lines, first_line, last_line) {
                ops.push(DestructiveOp {
                    kind: DestructiveKind::DropTable,
                    start_line: first_line,
                    end_line: last_line,
                    key: format!("drop-table:{}", collapse_sql_ws(stmt)),
                });
            }
        } else if truncate_regex().is_match(&masked) {
            if !any_raw_line_ignored(&raw_lines, first_line, last_line) {
                ops.push(DestructiveOp {
                    kind: DestructiveKind::Truncate,
                    start_line: first_line,
                    end_line: last_line,
                    key: format!("truncate:{}", collapse_sql_ws(stmt)),
                });
            }
        } else if let Some(caps) = alter_table_regex().captures(&masked) {
            let table = caps
                .name("name")
                .map(|m| collapse_sql_ws(&stmt[m.start()..m.end()]))
                .unwrap_or_default();
            for dc in drop_column_regex().captures_iter(&masked) {
                let m = dc.get(0).unwrap();
                let drop_start =
                    first_line + masked[..m.start()].bytes().filter(|&b| b == b'\n').count();
                let drop_end =
                    first_line + masked[..m.end()].bytes().filter(|&b| b == b'\n').count();
                if any_raw_line_ignored(&raw_lines, drop_start, drop_end) {
                    continue;
                }
                let col = dc
                    .name("col")
                    .map(|c| collapse_sql_ws(&stmt[c.start()..c.end()]))
                    .unwrap_or_default();
                ops.push(DestructiveOp {
                    kind: DestructiveKind::DropColumn,
                    start_line: drop_start,
                    end_line: drop_end,
                    key: format!("drop-column:{table}:{col}"),
                });
            }
        } else if delete_from_regex().is_match(&masked)
            && !where_clause_regex().is_match(&masked)
            && !any_raw_line_ignored(&raw_lines, first_line, last_line)
        {
            ops.push(DestructiveOp {
                kind: DestructiveKind::UnguardedDelete,
                start_line: first_line,
                end_line: last_line,
                key: format!("delete-from:{}", collapse_sql_ws(stmt)),
            });
        }
    }

    ops
}

fn consume_old_key(old_keys: &mut HashMap<String, usize>, key: &str) -> bool {
    if let Some(count) = old_keys.get_mut(key)
        && *count > 0
    {
        *count -= 1;
        return true;
    }
    false
}

fn should_report_destructive(
    added_lines: Option<&BTreeSet<usize>>,
    start: usize,
    end: usize,
    old_keys: &mut Option<HashMap<String, usize>>,
    key: &str,
) -> bool {
    match (old_keys, added_lines) {
        (None, lines) => range_in_scope(lines, start, end),
        (Some(map), Some(lines)) => {
            (start..=end).any(|l| lines.contains(&l)) || !consume_old_key(map, key)
        }
        (Some(map), None) => !consume_old_key(map, key),
    }
}

/// Diff-aware scan for destructive SQL statements in forward SQL migration files.
/// When `old_content` is `Some`, untouched destructive statements already present in `old_content`
/// stay quiet while newly introduced statements (including deletion-only edits such as stripping
/// a `WHERE` clause from `DELETE FROM`) are still flagged.
pub fn scan_destructive_sql_migrations_diff(
    rel_path: &str,
    old_content: Option<&str>,
    new_content: &str,
    added_lines: Option<&BTreeSet<usize>>,
) -> Vec<Finding> {
    if !is_sql_migration_path(rel_path) {
        return Vec::new();
    }

    let mut old_keys: Option<HashMap<String, usize>> = old_content.map(|old| {
        let mut counts = HashMap::new();
        for op in extract_destructive_ops(old) {
            *counts.entry(op.key).or_insert(0) += 1;
        }
        counts
    });

    let mut findings = Vec::new();
    for op in extract_destructive_ops(new_content) {
        if !should_report_destructive(
            added_lines,
            op.start_line,
            op.end_line,
            &mut old_keys,
            &op.key,
        ) {
            continue;
        }
        let line = op.start_line;
        let (message, fix) = match op.kind {
            DestructiveKind::DropTable => (
                format!("Destructive SQL migration (`DROP TABLE`) at {rel_path}:{line}"),
                "Avoid dropping tables in migrations unless data loss is intentional and backed up; prefer an expand-and-contract migration or confirm with a human reviewer before applying.".to_string(),
            ),
            DestructiveKind::Truncate => (
                format!("Destructive SQL migration (`TRUNCATE`) at {rel_path}:{line}"),
                "Avoid `TRUNCATE` in migrations because it wipes all table rows irreversibly; remove it or confirm with a human reviewer and back up data before applying.".to_string(),
            ),
            DestructiveKind::DropColumn => (
                format!(
                    "Destructive SQL migration (`ALTER TABLE ... DROP COLUMN`) at {rel_path}:{line}"
                ),
                "Dropping a column destroys existing data and can break running app versions during rollout; stop reading the column first (expand-and-contract) and confirm with a human reviewer before dropping.".to_string(),
            ),
            DestructiveKind::UnguardedDelete => (
                format!(
                    "Destructive SQL migration (`DELETE FROM` without `WHERE`) at {rel_path}:{line}"
                ),
                "Add an explicit `WHERE` clause to scope the `DELETE`, or confirm with a human reviewer and back up data if deleting every row in the table is intentional.".to_string(),
            ),
        };
        findings.push(finding(
            rel_path,
            line,
            "destructive-migration",
            message,
            fix,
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
        docs_url: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan_destructive_sql_migrations(
        rel_path: &str,
        content: &str,
        added_lines: Option<&BTreeSet<usize>>,
    ) -> Vec<Finding> {
        scan_destructive_sql_migrations_diff(rel_path, None, content, added_lines)
    }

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
        let pages_arrow = "export const getStaticProps = async () => ({ props: { key: process.env.SUPABASE_SERVICE_ROLE_KEY } });\n";
        assert!(
            scan_exposure("pages/tickets.tsx", pages_arrow, false).is_empty(),
            "Pages Router arrow expression data functions run on the server"
        );
        let pages_block = "export const getStaticProps = async () => {\n  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;\n  return { props: { key } };\n};\n";
        assert!(
            scan_exposure("pages/tickets.tsx", pages_block, false).is_empty(),
            "Pages Router block arrow data functions run on the server"
        );
        let pages_fn = "export async function getServerSideProps(): Promise<{ props: { key: string | undefined } }> {\n  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;\n  return { props: { key } };\n}\n";
        assert!(
            scan_exposure("pages/tickets.tsx", pages_fn, false).is_empty(),
            "Pages Router async function data functions run on the server"
        );
    }

    #[test]
    fn pages_router_masks_only_server_exports() {
        let page = [
            "// café 🚀",
            "export async function getServerSideProps() {",
            "  const brace = \"}\";",
            "  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;",
            "  return { props: { key, brace } };",
            "}",
            "export default function TicketsPage() {",
            "  const leaked = process.env.SUPABASE_SERVICE_ROLE_KEY;",
            "  return <div>{leaked}</div>;",
            "}",
        ]
        .join("\n");
        let findings = scan_exposure("pages/tickets.tsx", &page, false);
        let summary: Vec<_> = findings
            .iter()
            .map(|f| (f.symbol.as_deref().unwrap_or(""), f.line.unwrap_or(0)))
            .collect();
        assert_eq!(
            summary,
            vec![("service-role-in-client", 8)],
            "only component code outside getServerSideProps must fire: {findings:?}"
        );

        let single_line = "export const getStaticProps = () => process.env.SUPABASE_SERVICE_ROLE_KEY;\nexport default function Page() { return process.env.SUPABASE_SERVICE_ROLE_KEY; }\n";
        let single_findings = scan_exposure("pages/index.tsx", single_line, false);
        assert_eq!(single_findings.len(), 1, "{single_findings:?}");
        assert_eq!(single_findings[0].line, Some(2));

        let wrapped = "export const getStaticProps = withAuth(async () => {\n  return process.env.SUPABASE_SERVICE_ROLE_KEY;\n});\nexport default function Page() { return process.env.SUPABASE_SERVICE_ROLE_KEY; }\n";
        let wrapped_findings = scan_exposure("pages/wrapped.tsx", wrapped, false);
        assert_eq!(wrapped_findings.len(), 1, "{wrapped_findings:?}");
        assert_eq!(wrapped_findings[0].line, Some(4));

        let ternary = "export const getStaticProps = () => (cond) ? { props: { key: process.env.SUPABASE_SERVICE_ROLE_KEY } } : { props: {} };\nexport default function Page() { return process.env.SUPABASE_SERVICE_ROLE_KEY; }\n";
        let ternary_findings = scan_exposure("pages/ternary.tsx", ternary, false);
        assert_eq!(ternary_findings.len(), 1, "{ternary_findings:?}");
        assert_eq!(ternary_findings[0].line, Some(2));

        let non_pages = "export const getStaticProps = async () => {\n  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;\n  return { props: { key } };\n};\n";
        for path in [
            "src/components/Admin.tsx",
            "src/components/pages/Admin.tsx",
            "app/pages/Admin.tsx",
        ] {
            let non_pages_findings = scan_exposure(path, non_pages, false);
            assert_eq!(non_pages_findings.len(), 1, "{path}: {non_pages_findings:?}");
            assert_eq!(non_pages_findings[0].line, Some(2), "{path}");
        }

        let use_client_page = "\"use client\";\nexport async function getStaticProps() {\n  return { props: { key: process.env.SUPABASE_SERVICE_ROLE_KEY } };\n}\n";
        let use_client_findings = scan_exposure("pages/client.tsx", use_client_page, false);
        assert_eq!(use_client_findings.len(), 1, "{use_client_findings:?}");
        assert_eq!(use_client_findings[0].line, Some(3));
    }

    #[test]
    fn narrows_examples_exemption_for_use_client_and_real_sb_secrets() {
        let real_sb = format!("sb_secret_{}", "abcdefghijklmnop");
        for path in ["examples/next/components/Auth.tsx", "example/Auth.tsx"] {
            let use_client_env = "\"use client\";\nconst key = process.env.SUPABASE_SERVICE_ROLE_KEY;\n";
            let env_findings = scan_exposure(path, use_client_env, false);
            assert_eq!(env_findings.len(), 1, "{path}: {env_findings:?}");
            assert_eq!(
                env_findings[0].symbol.as_deref(),
                Some("service-role-in-client")
            );

            let use_client_sb = format!("\"use client\";\nconst key = \"{real_sb}\";\n");
            assert_eq!(
                scan_exposure(path, &use_client_sb, false).len(),
                1,
                "{path} must flag sb_secret_ under use client"
            );

            let bare_real_sb = format!("const exampleKey = \"{real_sb}\";\n");
            assert_eq!(
                scan_exposure(path, &bare_real_sb, false).len(),
                1,
                "{path} must flag non-placeholder sb_secret_ without use client"
            );

            let placeholder_sb = "const key = \"sb_secret_your_key_here\";\n";
            assert!(
                scan_exposure(path, placeholder_sb, false).is_empty(),
                "{path} must keep placeholder sb_secret_ quiet"
            );

            let bare_env = "const key = process.env.SUPABASE_SERVICE_ROLE_KEY;\n";
            assert!(
                scan_exposure(path, bare_env, false).is_empty(),
                "{path} must keep non-use-client env refs quiet"
            );
        }

        let server_example_sb = format!("const key = \"{real_sb}\";\n");
        assert!(
            scan_exposure("examples/server/seed.ts", &server_example_sb, false).is_empty(),
            "non-client example scripts must stay exempted"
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
            "keenrule_supabase_detect_{}",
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
            "keenrule_supabase_schemas_{}",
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

    #[test]
    fn sql_migration_path_matches_layouts_and_skips_rollbacks_tests_examples() {
        for included in [
            "supabase/migrations/20260101_init.sql",
            "apps/web/supabase/migrations/001.sql",
            "prisma/migrations/20260101_drop/migration.sql",
            "drizzle/0001_drop_users.sql",
            "packages/db/drizzle/0002.sql",
            "migrations/001_drop.sql",
            "db/migrations/001_drop.sql",
            "db/migrate/20260101_drop.sql",
            "sql/migrations/001_drop.sql",
            "flyway/V2__drop_users.sql",
            "alembic/versions/001_drop.sql",
            "DB/Migrations/001_Drop.SQL",
        ] {
            assert!(
                is_sql_migration_path(included),
                "expected migration path `{included}` to qualify"
            );
        }

        for excluded in [
            "migrations/001_init.down.sql",
            "migrations/20260101_init/down.sql",
            "db/migrations/rollback.sql",
            "db/migrations/rollback_001.sql",
            "db/migrations/001_rollback.sql",
            "flyway/V2__rollback_users.sql",
            "flyway/V20260101__ROLLBACK.SQL",
            "supabase/migrations/20260101.down.sql",
            "tests/migrations/001_drop.sql",
            "migrations/fixtures/001_drop.sql",
            "migrations/001_test.sql",
            "examples/migrations/001_drop.sql",
            "docs/examples/supabase/migrations/001_drop.sql",
            "queries/cleanup.sql",
            "scripts/reset_dev.sql",
        ] {
            assert!(
                !is_sql_migration_path(excluded),
                "expected `{excluded}` to be excluded"
            );
        }
    }

    #[test]
    fn destructive_sql_migrations_flags_drop_truncate_drop_column_and_unguarded_delete() {
        let sql = [
            "DROP TABLE users;",
            "DROP TABLE IF EXISTS public.legacy CASCADE;",
            "TRUNCATE TABLE public.orders;",
            "TRUNCATE sessions;",
            "ALTER TABLE users DROP COLUMN legacy_email;",
            "ALTER TABLE IF EXISTS public.accounts",
            "  DROP COLUMN IF EXISTS old_a,",
            "  DROP COLUMN old_b;",
            "DELETE FROM public.audit_logs;",
            r#"DELETE FROM "where" RETURNING 'where';"#,
        ]
        .join("\n");

        let findings = scan_destructive_sql_migrations("migrations/001_cleanup.sql", &sql, None);
        let summary: Vec<_> = findings
            .iter()
            .map(|f| {
                (
                    f.code.as_str(),
                    f.severity,
                    f.symbol.as_deref().unwrap_or(""),
                    f.line.unwrap_or(0),
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                ("KEEN011", Severity::Warning, "destructive-migration", 1),
                ("KEEN011", Severity::Warning, "destructive-migration", 2),
                ("KEEN011", Severity::Warning, "destructive-migration", 3),
                ("KEEN011", Severity::Warning, "destructive-migration", 4),
                ("KEEN011", Severity::Warning, "destructive-migration", 5),
                ("KEEN011", Severity::Warning, "destructive-migration", 7),
                ("KEEN011", Severity::Warning, "destructive-migration", 8),
                ("KEEN011", Severity::Warning, "destructive-migration", 9),
                ("KEEN011", Severity::Warning, "destructive-migration", 10),
            ],
            "unexpected findings: {findings:?}"
        );
    }

    #[test]
    fn destructive_sql_migrations_allows_safe_ddl_comments_strings_dollar_quotes_and_ignore() {
        let sql = [
            "-- DROP TABLE commented_out;",
            "/* TRUNCATE block_commented; /* nested */ DELETE FROM nested_commented; */",
            "CREATE TABLE users (",
            "  id int primary key,",
            "  org_id int REFERENCES orgs(id) ON DELETE CASCADE",
            ");",
            "ALTER TABLE users ADD COLUMN phone text DEFAULT 'never DROP COLUMN foo';",
            "ALTER TABLE users ADD COLUMN hint text DEFAULT $$DROP COLUMN bar$$;",
            r#"ALTER TABLE "drop column" ADD COLUMN safe_col int;"#,
            "ALTER TABLE users DROP CONSTRAINT fk_org;",
            "ALTER TABLE users ALTER COLUMN email DROP NOT NULL;",
            "CREATE INDEX idx_users ON users(id);",
            "DROP INDEX idx_users;",
            "DROP VIEW v_users;",
            "DROP FUNCTION fn_users();",
            "DROP POLICY p_users ON users;",
            "DROP TRIGGER trg_users ON users;",
            "DROP TEMP TABLE tmp_users;",
            "DROP TEMPORARY TABLE IF EXISTS tmp_orders;",
            "DELETE FROM users WHERE id = 1;",
            "DELETE FROM public.sessions",
            "  WHERE expires_at < NOW();",
            "INSERT INTO logs (msg) VALUES ('DROP TABLE in_string; TRUNCATE x; DELETE FROM y;');",
            "CREATE FUNCTION reset_tmp() RETURNS void AS $$",
            "BEGIN",
            "  DROP TABLE IF EXISTS scratch;",
            "  TRUNCATE scratch_log;",
            "  DELETE FROM scratch_queue;",
            "END;",
            "$$ LANGUAGE plpgsql;",
            "DO $do$ BEGIN DELETE FROM scratch; END $do$;",
            "DROP TABLE suppressed_local; -- keenrule:ignore",
            "ALTER TABLE users",
            "  DROP COLUMN suppressed_multiline; -- keenrule:ignore",
        ]
        .join("\n");

        let findings = scan_destructive_sql_migrations("drizzle/0003_safe.sql", &sql, None);
        assert!(findings.is_empty(), "expected zero findings: {findings:?}");

        // Down/rollback migrations must also stay silent even with destructive DDL.
        assert!(
            scan_destructive_sql_migrations(
                "migrations/003_init.down.sql",
                "DROP TABLE users;\nTRUNCATE orders;\n",
                None,
            )
            .is_empty()
        );
    }

    #[test]
    fn destructive_sql_migrations_respects_added_lines_scoping() {
        let sql = [
            "DROP TABLE legacy_v1;",
            "CREATE TABLE kept (id int);",
            "TRUNCATE new_v2;",
            "ALTER TABLE accounts",
            "  DROP COLUMN historical_col,",
            "  ADD COLUMN safe_col text;",
        ]
        .join("\n");

        let safe_edit = BTreeSet::from([2usize, 6usize]);
        assert!(
            scan_destructive_sql_migrations("migrations/001.sql", &sql, Some(&safe_edit)).is_empty(),
            "untouched destructive lines must not be re-flagged"
        );

        let new_truncate = BTreeSet::from([3usize]);
        let findings =
            scan_destructive_sql_migrations("migrations/001.sql", &sql, Some(&new_truncate));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].line, Some(3));
        assert_eq!(findings[0].symbol.as_deref(), Some("destructive-migration"));

        let new_drop_col = BTreeSet::from([5usize]);
        let col_findings =
            scan_destructive_sql_migrations("migrations/001.sql", &sql, Some(&new_drop_col));
        assert_eq!(col_findings.len(), 1, "{col_findings:?}");
        assert_eq!(col_findings[0].line, Some(5));
    }

    #[test]
    fn destructive_sql_migrations_handles_brackets_clause_scoped_ignore_and_stripped_where() {
        // Bracketed identifiers must not spoof WHERE or DROP COLUMN.
        let bracket_sql = [
            "DELETE FROM [where];",
            "ALTER TABLE [drop column] ADD COLUMN safe_col int;",
            "TRUNCATE [dbo].[users];",
            "DELETE FROM users WHERE a[b[1]] = 2;",
            "ALTER TABLE [dbo].[accounts] DROP COLUMN [old email];",
        ]
        .join("\n");
        let bracket_findings =
            scan_destructive_sql_migrations("migrations/010_brackets.sql", &bracket_sql, None);
        let lines: Vec<usize> = bracket_findings
            .iter()
            .filter_map(|f| f.line)
            .collect();
        assert_eq!(lines, vec![1, 3, 5], "{bracket_findings:?}");

        // A pre-existing inline ignore on an earlier ADD COLUMN line must NOT mask a newly added DROP COLUMN.
        let old_alter = [
            "ALTER TABLE accounts",
            "  ADD COLUMN col_a text, -- keenrule:ignore",
            "  ADD COLUMN col_b text;",
        ]
        .join("\n");
        let new_alter = [
            "ALTER TABLE accounts",
            "  ADD COLUMN col_a text, -- keenrule:ignore",
            "  ADD COLUMN col_b text,",
            "  DROP COLUMN secret;",
        ]
        .join("\n");
        let added = BTreeSet::from([3usize, 4usize]);
        let alter_findings = scan_destructive_sql_migrations_diff(
            "migrations/011_alter.sql",
            Some(&old_alter),
            &new_alter,
            Some(&added),
        );
        assert_eq!(alter_findings.len(), 1, "{alter_findings:?}");
        assert_eq!(alter_findings[0].line, Some(4));

        // Removing WHERE from a multiline DELETE FROM (deletion-only diff with empty added_lines) must be caught.
        let old_del = "DELETE FROM legacy_keep;\nDELETE FROM users\nWHERE id = 1\n;\n";
        let new_del = "DELETE FROM legacy_keep;\nDELETE FROM users\n;\n";
        let empty = BTreeSet::new();
        let del_findings = scan_destructive_sql_migrations_diff(
            "migrations/012_delete.sql",
            Some(old_del),
            new_del,
            Some(&empty),
        );
        assert_eq!(del_findings.len(), 1, "{del_findings:?}");
        assert_eq!(del_findings[0].line, Some(2));
        assert!(del_findings[0].message.contains("DELETE FROM"), "{del_findings:?}");

        // PostgreSQL 1D/2D ARRAY['[...]'] literals, T-SQL `]]` escapes, and comment/semicolon chars inside backticks/brackets.
        let pg_tsql = [
            "ALTER TABLE filters ADD COLUMN tags text[] DEFAULT ARRAY['[default]'], DROP COLUMN old_pattern;",
            "ALTER TABLE filters ADD COLUMN tags2 text[] DEFAULT ARRAY ['[default]'], DROP COLUMN old_pattern2;",
            "ALTER TABLE filters ADD COLUMN mat text[][] DEFAULT ARRAY[['[default]']], DROP COLUMN old_mat;",
            "ALTER TABLE filters ADD COLUMN mat2 text[][] DEFAULT ARRAY[ ['[default]'] ], DROP COLUMN old_mat2;",
            "DELETE FROM tokens USING unnest(ARRAY['[expired]']) AS t(val) WHERE tokens.tag = t.val;",
            "ALTER TABLE [foo]] DROP COLUMN bar] ADD COLUMN safe int;",
            "ALTER TABLE `user--flags` DROP COLUMN legacy_col;",
            "ALTER TABLE [user--flags] DROP COLUMN legacy_col2;",
            "ALTER TABLE `user;flags` DROP COLUMN legacy_col3;",
            "ALTER TABLE [user]]--flags;x] DROP COLUMN legacy_col4;",
        ]
        .join("\n");
        let pg_tsql_findings =
            scan_destructive_sql_migrations("migrations/013_pg_tsql.sql", &pg_tsql, None);
        let pg_tsql_lines: Vec<usize> =
            pg_tsql_findings.iter().filter_map(|f| f.line).collect();
        assert_eq!(
            pg_tsql_lines,
            vec![1, 2, 3, 4, 7, 8, 9, 10],
            "{pg_tsql_findings:?}"
        );

        // Leading UTF-8 BOM must not hide the first statement.
        let bom_findings =
            scan_destructive_sql_migrations("migrations/014_bom.sql", "\u{feff}DROP TABLE users;\n", None);
        assert_eq!(bom_findings.len(), 1, "{bom_findings:?}");
        assert_eq!(bom_findings[0].line, Some(1));
        assert_eq!(bom_findings[0].code, "KEEN011");
        assert_eq!(bom_findings[0].severity, Severity::Warning);
    }
}
