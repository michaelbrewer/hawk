use crate::report::{Finding, Severity};
use regex::Regex;
use std::sync::OnceLock;

pub const RULE_CODE: &str = "HAWK011";
pub const CHECK_NAME: &str = "backend-exposure";

fn public_secret_env_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(?:NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|PUBLIC_)[A-Z0-9_]*(?:SERVICE_ROLE|SECRET_KEY|PRIVATE_KEY|DB_PASSWORD|DATABASE_URL|ACCESS_TOKEN|AUTH_TOKEN)[A-Z0-9_]*"#,
        )
        .expect("public secret env regex must compile")
    })
}

fn service_role_ref_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:process\.env\.[A-Z0-9_]*SERVICE_ROLE|import\.meta\.env\.[A-Z0-9_]*SERVICE_ROLE|sb_secret_[A-Za-z0-9_-]{8,})"#,
        )
        .expect("service role regex must compile")
    })
}

fn create_table_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?P<name>(?:"?[A-Za-z_][\w$]*"?\.)?"?[A-Za-z_][\w$]*"?)"#)
            .expect("create table regex must compile")
    })
}

fn rls_enable_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b"#)
            .expect("rls enable regex must compile")
    })
}

fn rls_disable_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b"#)
            .expect("rls disable regex must compile")
    })
}

fn firebase_open_write_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:allow\s+(?:read\s*,\s*)?write(?:\s*,\s*read)?\s*:\s*if\s+true\b)|(?:"\.write"\s*:\s*true)"#,
        )
        .expect("firebase write regex must compile")
    })
}

fn firebase_open_read_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:allow\s+read(?:\s*,\s*write)?\s*:\s*if\s+true\b)|(?:"\.read"\s*:\s*true)"#)
            .expect("firebase read regex must compile")
    })
}

/// True when the path is a client bundle candidate rather than a server route.
pub fn is_client_code_path(rel_path: &str) -> bool {
    let p = rel_path.replace('\\', "/").to_ascii_lowercase();
    if p.contains("/api/")
        || p.contains("/server/")
        || p.starts_with("server/")
        || p.contains("supabase/functions/")
        || p.contains("/functions/")
        || p.ends_with(".server.ts")
        || p.ends_with(".server.js")
        || p.ends_with("/route.ts")
        || p.ends_with("/route.tsx")
        || p.ends_with("/route.js")
        || p.contains("/app/api/")
        || p.contains("/pages/api/")
    {
        return false;
    }
    if p.ends_with("/page.tsx")
        || p.ends_with("/page.jsx")
        || p.ends_with("/layout.tsx")
        || p.ends_with("/layout.jsx")
        || p.ends_with("page.tsx")
        || p.ends_with("layout.tsx")
    {
        return false;
    }
    p.ends_with(".tsx")
        || p.ends_with(".jsx")
        || p.ends_with(".vue")
        || p.ends_with(".svelte")
        || ((p.starts_with("src/")
            || p.starts_with("components/")
            || p.starts_with("pages/")
            || p.contains("/components/")
            || p.contains("/pages/"))
            && (p.ends_with(".ts") || p.ends_with(".js") || p.ends_with(".mjs")))
}

pub fn is_sql_path(rel_path: &str) -> bool {
    rel_path.to_ascii_lowercase().ends_with(".sql")
}

fn is_test_like_path(rel_path: &str) -> bool {
    let p = rel_path.replace('\\', "/").to_ascii_lowercase();
    p.contains(".test.")
        || p.contains(".spec.")
        || p.contains("/__tests__/")
        || p.contains("/tests/")
        || p.contains("/test/")
}

fn is_supabase_migration_sql(rel_path: &str) -> bool {
    let p = rel_path.replace('\\', "/").to_ascii_lowercase();
    p.ends_with(".sql")
        && (p.contains("supabase/migrations/") || p.starts_with("supabase/migrations/"))
        && !is_test_like_path(&p)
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
    is_sql_path(rel_path)
        || is_firebase_rules_path(rel_path)
        || is_client_code_path(rel_path)
        || rel_path.to_ascii_lowercase().ends_with(".env")
        || rel_path
            .rsplit('/')
            .next()
            .is_some_and(|b| b.starts_with(".env"))
        || rel_path.ends_with(".ts")
        || rel_path.ends_with(".js")
        || rel_path.ends_with(".tsx")
        || rel_path.ends_with(".jsx")
}

/// Scan a file for backend exposure mistakes common in AI-built apps (HAWK011).
pub fn scan_exposure(rel_path: &str, content: &str, supabase_repo: bool) -> Vec<Finding> {
    let mut findings = Vec::new();
    let test_path = is_test_like_path(rel_path);
    let pages_server = content.contains("getStaticProps") || content.contains("getServerSideProps");
    let example_path = {
        let p = rel_path.replace('\\', "/").to_ascii_lowercase();
        p.contains("/example/") || p.contains("/examples/") || p.starts_with("examples/")
    };
    let client = !test_path
        && !pages_server
        && !example_path
        && (is_client_code_path(rel_path)
            || content.contains("\"use client\"")
            || content.contains("'use client'"));

    for (idx, line) in content.lines().enumerate() {
        if line.contains("hawk:ignore") {
            continue;
        }
        let line_num = idx + 1;

        if let Some(m) = public_secret_env_regex().find(line) {
            let name = m.as_str();
            let upper = name.to_ascii_uppercase();
            if upper.contains("ANON")
                || upper.contains("PUBLISHABLE")
                || upper.contains("FIREBASE_DATABASE_URL")
                || (upper.ends_with("_URL") && !upper.contains("DATABASE_URL"))
            {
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

        if client && service_role_ref_regex().is_match(line) {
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

        if is_firebase_rules_path(rel_path) {
            if firebase_open_write_regex().is_match(line) {
                findings.push(finding(
                    rel_path,
                    line_num,
                    "firebase-open-write",
                    format!("Firebase rules allow unauthenticated writes at {rel_path}:{line_num}"),
                    "Replace `if true` / `\".write\": true` with an auth condition such as `request.auth != null` and least-privilege path checks.".to_string(),
                    Severity::Error,
                ));
            } else if firebase_open_read_regex().is_match(line) {
                findings.push(finding(
                    rel_path,
                    line_num,
                    "firebase-open-read",
                    format!("Firebase rules allow unauthenticated reads at {rel_path}:{line_num}"),
                    "Confirm this data is meant to be public. Otherwise require `request.auth != null` or a tighter rule.".to_string(),
                    Severity::Warning,
                ));
            }
        }
    }

    if supabase_repo && is_supabase_migration_sql(rel_path) {
        findings.extend(scan_sql_rls(rel_path, content));
    }

    findings
}

fn scan_sql_rls(rel_path: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    if rls_disable_regex().is_match(content) {
        let line = content
            .lines()
            .position(|l| rls_disable_regex().is_match(l))
            .map(|i| i + 1)
            .unwrap_or(1);
        findings.push(finding(
            rel_path,
            line,
            "rls-disabled",
            format!("Row Level Security is disabled in {rel_path}:{line}"),
            "Keep RLS enabled on exposed tables and write policies for `anon` / `authenticated`. Only disable RLS with a reviewed, documented exception.".to_string(),
            Severity::Error,
        ));
    }

    let creates: Vec<(usize, String)> = content
        .lines()
        .enumerate()
        .filter_map(|(idx, line)| {
            create_table_regex().captures(line).map(|c| {
                (
                    idx + 1,
                    c.name("name")
                        .map(|m| m.as_str().trim_matches('"').to_string())
                        .unwrap_or_else(|| "table".to_string()),
                )
            })
        })
        .collect();
    if creates.is_empty() {
        return findings;
    }
    for (line, name) in creates {
        if table_enables_rls(content, &name) {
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

fn table_enables_rls(content: &str, name: &str) -> bool {
    let bare = name
        .rsplit('.')
        .next()
        .unwrap_or(name)
        .trim_matches('"')
        .to_ascii_lowercase();
    content.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        rls_enable_regex().is_match(line) && lower.contains(&bare)
    })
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
    }
}
