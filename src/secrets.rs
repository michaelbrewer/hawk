use crate::report::{Finding, Severity};
use regex::Regex;
use std::sync::OnceLock;

struct SecretRule {
    name: &'static str,
    label: &'static str,
    regex: Regex,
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
        let defs: &[(&str, &str, &str)] = &[
            (
                "aws-access-key",
                "AWS Access Key ID",
                r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            ),
            (
                "github-token",
                "GitHub Token",
                r"\b(?:gh[opsu]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b",
            ),
            (
                "gitlab-token",
                "GitLab Token",
                r"\bglpat-[A-Za-z0-9_-]{20,}\b",
            ),
            (
                "npm-token",
                "npm Token",
                r"\bnpm_[A-Za-z0-9]{30,}\b",
            ),
            (
                "huggingface-token",
                "HuggingFace Token",
                r"\bhf_[A-Za-z0-9]{30,}\b",
            ),
            (
                "api-secret-key",
                "API secret key",
                r"\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{20,}|rk_live_[A-Za-z0-9]{20,})\b",
            ),
            (
                "slack-token",
                "Slack Token",
                r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b",
            ),
            (
                "google-api-key",
                "Google API Key",
                r"\bAIza[0-9A-Za-z_-]{35}\b",
            ),
            (
                "private-key",
                "Private Key",
                r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----",
            ),
            (
                "database-url",
                "Database connection string",
                r#"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?)://[^:\s/]*:[^@\s/]{6,}@[^\s/"'`(),;]+"#,
            ),
            (
                "hardcoded-secret",
                "hardcoded secret",
                r#"(?i)\b(?:api_key|secret_key|private_key|auth_token|access_token|db_password)["']?\s*[:=]\s*["'][A-Za-z0-9_\-/+=]{16,}["']"#,
            ),
        ];

        defs.iter()
            .map(|(name, label, pattern)| SecretRule {
                name,
                label,
                regex: Regex::new(pattern).expect("built-in secret regex must compile"),
            })
            .collect()
    })
}

fn has_placeholder(matched: &str) -> bool {
    let lower = matched.to_ascii_lowercase();
    PLACEHOLDERS.iter().any(|p| lower.contains(p))
}

fn redact(raw: &str) -> String {
    if raw.chars().count() < 8 {
        return "****".to_string();
    }
    let prefix: String = raw.chars().take(4).collect();
    format!("{prefix}****")
}

/// Scan source text for hardcoded secrets and credentials (HAWK007).
pub fn scan_secrets(rel_path: &str, content: &str, lang_id: Option<&str>) -> Vec<Finding> {
    let rules = secret_rules();
    let mut findings = Vec::new();

    for (idx, line) in content.lines().enumerate() {
        if line.is_empty() || line.contains("hawk:ignore") {
            continue;
        }

        for rule in rules {
            if let Some(m) = rule.regex.find(line) {
                // Filter placeholders against only the matched secret, not surrounding comments/var names.
                if has_placeholder(m.as_str()) {
                    continue;
                }
                // Skip dynamic PEM templates (e.g. `` `-----BEGIN PRIVATE KEY-----\n${btoa(...)}` ``)
                if rule.name == "private-key"
                    && (line.contains("${") || line.contains("format!(") || line.contains("btoa("))
                {
                    break;
                }

                let line_num = idx + 1;
                let masked = redact(m.as_str());
                findings.push(Finding {
                    code: "HAWK007".to_string(),
                    check: "no-secrets".to_string(),
                    severity: Severity::Error,
                    language: lang_id.map(str::to_string),
                    file: rel_path.to_string(),
                    line: Some(line_num),
                    symbol: Some(rule.name.to_string()),
                    message: format!(
                        "Hardcoded {} detected ({masked}) at {rel_path}:{line_num}",
                        rule.label
                    ),
                    fix: format!(
                        "Remove hardcoded {} at {rel_path}:{line_num}, rotate the credential if exposed, and load it from an environment variable or secret manager instead.",
                        rule.label
                    ),
                });
                break;
            }
        }
    }

    findings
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
        let db = "postgresql://svc_prod:Str0ngPass99!@db.internal:5432/prod"; // hawk:ignore
        let generic = r#"api_key = "Q7wE9rT1yU3iO5pA7sD9fG1h""#; // hawk:ignore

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
            assert_eq!(finding.code, "HAWK007");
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
    fn ignores_placeholders_and_hawk_ignore_lines() {
        let aws_example = format!("AKIA{}", "IOSFODNN7EXAMPLE");
        let aws_ignored = format!("AKIA{}", "Z9Q2M7K4P8R1W3N6");
        let content = [
            format!("const AWS = \"{aws_example}\";"),
            format!("const IGNORED = \"{aws_ignored}\"; // hawk:ignore"),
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
}
