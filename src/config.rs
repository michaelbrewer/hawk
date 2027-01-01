use crate::policy::PolicyConfig;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Config {
    pub ignore: Vec<String>,
    pub checks: ChecksConfig,
    pub policy: PolicyConfig,
    pub pretool: PretoolConfig,
    pub frameworks: HashMap<String, FrameworkOverride>,
    pub custom_languages: Vec<CustomLanguageConfig>,
    pub plugins: Vec<ExternalPlugin>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct PretoolConfig {
    pub allow: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ChecksConfig {
    pub require_tests: bool,
    pub no_removed_tests: bool,
    pub require_assertions: bool,
    pub dead_code: bool,
    pub no_secrets: bool,
    pub ci_supply_chain: bool,
    pub tamper_detection: bool,
    pub backend_exposure: bool,
    pub agent_config: bool,
    pub dependency_review: bool,
    pub test_integrity: bool,
    pub test_settings: bool,
    pub test_special_casing: bool,
    pub python_analyzers: bool,
    pub silenced_checks: bool,
    pub type_escape: bool,
    pub swallowed_errors: bool,
    pub over_mocking: bool,
    pub diff_size: bool,
    pub max_diff_lines: usize,
    pub strictness_weakening: bool,
    pub unvalidated_parse: bool,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct FrameworkOverride {
    pub entrypoint_annotations: Vec<String>,
    pub entrypoint_names: Vec<String>,
    pub assertion_patterns: Vec<String>,
    pub test_file_patterns: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CustomLanguageConfig {
    pub id: String,
    pub display_name: String,
    pub extensions: Vec<String>,
    #[serde(default = "default_c_style")]
    pub comment_style: String,
    #[serde(default = "default_braces")]
    pub block_style: String,
    #[serde(default)]
    pub inline_tests: bool,
    #[serde(default)]
    pub frameworks: Vec<String>,
    #[serde(default)]
    pub test_file_patterns: Vec<String>,
    #[serde(default)]
    pub test_fn_patterns: Vec<String>,
    #[serde(default)]
    pub test_annotation_markers: Vec<String>,
    #[serde(default)]
    pub skip_markers: Vec<String>,
    #[serde(default)]
    pub assertion_patterns: Vec<String>,
    #[serde(default)]
    pub fn_decl_patterns: Vec<String>,
    #[serde(default)]
    pub entrypoint_annotations: Vec<String>,
    #[serde(default)]
    pub entrypoint_names: Vec<String>,
    #[serde(default = "default_test_hint")]
    pub suggested_test_hint: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ExternalPlugin {
    pub name: String,
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub languages: Vec<String>,
}

fn default_c_style() -> String {
    "c".to_string()
}

fn default_braces() -> String {
    "braces".to_string()
}

fn default_test_hint() -> String {
    "Add a matching test file with assertions covering the new behavior.".to_string()
}

impl Default for ChecksConfig {
    fn default() -> Self {
        Self {
            require_tests: true,
            no_removed_tests: true,
            require_assertions: true,
            dead_code: true,
            no_secrets: true,
            ci_supply_chain: true,
            tamper_detection: true,
            backend_exposure: true,
            agent_config: true,
            dependency_review: true,
            test_integrity: true,
            test_settings: true,
            test_special_casing: true,
            python_analyzers: true,
            silenced_checks: true,
            type_escape: true,
            swallowed_errors: true,
            over_mocking: true,
            diff_size: false,
            max_diff_lines: 800,
            strictness_weakening: true,
            unvalidated_parse: true,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, String> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
        Self::parse(&raw, &path.display().to_string())
    }

    pub fn parse(raw: &str, label: &str) -> Result<Self, String> {
        toml::from_str(raw).map_err(|e| format!("invalid TOML in {label}: {e}"))
    }
}

pub fn default_ignore_dirs() -> &'static [&'static str] {
    &[
        ".git",
        ".keenrule",
        ".claude",
        "storybook-static",
        "DerivedData",
        ".build",
        "Pods",
        ".expo",
        ".turbo",
        "target",
        "node_modules",
        "dist",
        "build",
        "out",
        ".next",
        ".nuxt",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        "vendor",
        ".gradle",
        ".idea",
        ".vscode",
        "coverage",
        "bin",
        "obj",
    ]
}

pub(crate) const STARTER_CHECKS_TOML: &str = r#"[checks]
require_tests = true
no_removed_tests = true
require_assertions = true
dead_code = true
no_secrets = true
ci_supply_chain = true
tamper_detection = true
backend_exposure = true
agent_config = true
dependency_review = true
test_integrity = true
test_settings = true
test_special_casing = true
python_analyzers = true
silenced_checks = true
type_escape = true
swallowed_errors = true
over_mocking = true
strictness_weakening = true
unvalidated_parse = true
# Opt-in oversized-diff review flag (KEEN023). Off by default.
# diff_size = true
# max_diff_lines = 800
"#;

pub fn starter_toml() -> &'static str {
    static STARTER: OnceLock<String> = OnceLock::new();
    STARTER.get_or_init(|| {
        [
            r#"# Keenrule guardrail configuration (.keenrule.toml)
# Works out of the box with zero config; customize frameworks, ignores, or plugins below.

ignore = [
  # "generated/",
  # "migrations/",
]

"#,
            STARTER_CHECKS_TOML,
            r#"
# Policy-as-code for gradual legacy migration (off | warn | error):
# [policy]
# baseline_file = ".keenrule-baseline.json"
#
# [policy.rules]
# dead-code = "warn"
#
# [[policy.overrides]]
# paths = ["legacy/**"]
# owner = "platform-team"
# reason = "JIRA-1234 legacy cleanup"
# expires = "2027-06-01"
# [policy.overrides.rules]
# require-tests = "warn"
# dead-code = "off"

# Opt out specific pre-tool destructive-command guard rules (commit on the base branch):
# [pretool]
# allow = ["git-force-with-lease", "supabase-db-reset"]

# Extend any built-in language with custom framework annotations or assertion helpers:
# [frameworks.java]
# entrypoint_annotations = ["@MyCustomListener", "@InternalEndpoint"]
# entrypoint_names = ["customBootstrap"]
# assertion_patterns = ["myCustomAssert\\s*\\("]

# [frameworks.python]
# entrypoint_annotations = ["@my_app.task"]

# Plug in a structured built-in preset (ruff, oxlint, knip, jscpd, shellcheck, hadolint, trivy, zizmor, sqruff)
# or any custom CLI (SARIF/JSON output is parsed into canonical file/line findings):
# [[plugins]]
# name = "ruff"
"#,
        ]
        .concat()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starter_toml_includes_all_checks_and_omits_vulture_plugin() {
        let starter = starter_toml();
        assert!(starter.contains(STARTER_CHECKS_TOML));
        assert!(!starter.contains("name = \"vulture\""));
        for key in [
            "require_tests = true",
            "no_removed_tests = true",
            "require_assertions = true",
            "dead_code = true",
            "no_secrets = true",
            "ci_supply_chain = true",
            "tamper_detection = true",
            "backend_exposure = true",
            "agent_config = true",
            "dependency_review = true",
            "test_integrity = true",
            "test_settings = true",
            "test_special_casing = true",
            "python_analyzers = true",
            "silenced_checks = true",
            "type_escape = true",
            "swallowed_errors = true",
            "over_mocking = true",
            "strictness_weakening = true",
            "unvalidated_parse = true",
            "# diff_size = true",
            "# max_diff_lines = 800",
        ] {
            assert!(starter.contains(key), "starter_toml missing {key}");
        }

        let cfg = Config::parse(starter, "starter.toml").unwrap();
        assert!(cfg.checks.tamper_detection);
        assert!(cfg.checks.python_analyzers);
        assert!(cfg.checks.unvalidated_parse);
        assert!(!cfg.checks.diff_size);
        assert_eq!(cfg.checks.max_diff_lines, 800);
        assert!(cfg.plugins.is_empty());
    }
}
