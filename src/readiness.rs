use crate::agent_cfg;
use crate::checks;
use crate::ci_sec;
use crate::config::{self, Config};
use crate::git;
use crate::hooks;
use crate::lang::{CommentStyle, LanguageRegistry};
use crate::parse;
use crate::policy;
use crate::report::Severity;
use crate::wizard;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Instant;
use walkdir::WalkDir;

const MAX_NON_GIT_WALK_DEPTH: usize = 16;
const MAX_NON_GIT_SCANNED_FILES: usize = 5_000;
const MAX_READ_BYTES: u64 = 2 * 1024 * 1024;
const MAX_AGENT_DOC_LINES: usize = 300;

const RANK_TRACKED_SECRETS: u8 = 10;
const RANK_PERMISSION_BYPASS: u8 = 11;
const RANK_GITIGNORE_MISSING: u8 = 12;
const RANK_ZERO_TESTS: u8 = 13;
const RANK_KEENRULE_HOOKS: u8 = 20;
const RANK_KEEN008: u8 = 30;
const RANK_CLAUDE_DENY: u8 = 31;
const RANK_PR_CI: u8 = 32;
const RANK_LOCKFILE: u8 = 33;
const RANK_GITIGNORE_PARTIAL: u8 = 40;
const RANK_KEENRULE_CONFIG: u8 = 41;
const RANK_CODEOWNERS: u8 = 42;
const RANK_DIFF_SIZE: u8 = 43;
const RANK_INSTRUCTIONS: u8 = 44;
const RANK_MISSING_SUBPROJECT_TESTS: u8 = 45;
const RANK_TSCONFIG_STRICT: u8 = 46;
const RANK_CLAUDE_SANDBOX: u8 = 50;
const RANK_DEPLOY_GATE: u8 = 51;
const RANK_OPS_SIGNAL: u8 = 52;

const AGENT_HOOK_FILES: &[(&str, &str)] = &[
    (".claude/settings.json", "claude"),
    (".cursor/hooks.json", "cursor"),
    (".codex/hooks.json", "codex"),
    (".gemini/settings.json", "gemini"),
    (".github/hooks/keenrule.json", "copilot"),
    (".grok/hooks/keenrule.json", "grok"),
    (".agents/hooks.json", "antigravity"),
];

const BYPASS_CONFIG_FILES: &[&str] = &[
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".codex/config.toml",
    ".gemini/settings.json",
    ".cursor/hooks.json",
];

const CODEOWNERS_PATHS: &[&str] = &[
    "CODEOWNERS",
    ".github/CODEOWNERS",
    "docs/CODEOWNERS",
    ".gitlab/CODEOWNERS",
];

const JS_LOCKFILES: &[&str] = &[
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
];

const PY_LOCKFILES: &[&str] = &["uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock"];

const UNVERIFIABLE_LOCALLY: &[&str] = &[
    "GitHub/GitLab branch protection & required status checks / PR reviewers",
    "Developer local ~/.claude/settings.json and production credential isolation",
    "Live cloud posture, IaC drift, and AWS Well-Architected controls (AWS Config / Security Hub / WA Tool)",
    "Database backups / PITR and live blue-green/canary rollback alarms",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PillarStatus {
    Pass,
    Warn,
    Fail,
    NotApplicable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadinessReport {
    pub schema_version: String,
    pub tool: String,
    pub repo_name: String,
    pub elapsed_ms: u128,
    pub tier: u8,
    pub tier_label: String,
    pub autonomy_guidance: String,
    pub languages_detected: Vec<String>,
    pub subprojects_detected: Vec<String>,
    pub pillars: Vec<PillarResult>,
    pub next_steps: Vec<NextStep>,
    pub unverifiable_locally: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PillarResult {
    pub id: String,
    pub name: String,
    pub status: PillarStatus,
    pub checks: Vec<ReadinessCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadinessCheck {
    pub id: String,
    pub status: PillarStatus,
    pub passed: bool,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NextStep {
    pub priority: u8,
    pub pillar: String,
    pub title: String,
    pub command: String,
}

struct RankedStep {
    rank: u8,
    pillar: &'static str,
    title: String,
    command: String,
}

fn push_step(
    steps: &mut Vec<RankedStep>,
    rank: u8,
    pillar: &'static str,
    title: impl Into<String>,
    command: impl Into<String>,
) {
    steps.push(RankedStep {
        rank,
        pillar,
        title: title.into(),
        command: command.into(),
    });
}

struct ReadinessRegexes {
    keenrule_hook_cmd: Regex,
    keenrule_ci_cmd: Regex,
    ci_test_cmd: Regex,
    ci_install_cmd: Regex,
    pr_trigger: Regex,
    deploy_cmd: Regex,
    tf_root_block: Regex,
    tf_cloud_block: Regex,
    tf_backend_block: Regex,
    tf_s3_lockfile: Regex,
    tf_s3_dynamodb: Regex,
}

fn regexes() -> &'static ReadinessRegexes {
    static RE: OnceLock<ReadinessRegexes> = OnceLock::new();
    RE.get_or_init(|| {
        let compile = |pat: &str| Regex::new(pat).expect("built-in readiness regex must compile");
        ReadinessRegexes {
            keenrule_hook_cmd: compile(
                r"\bkeenrule\s+(?:hook-stop|hook-pretool|hook-antigravity-stop|check)\b",
            ),
            keenrule_ci_cmd: compile(
                r#"(?i)(?:\bkeenrule\s+check\b|^\s*(?:-\s*)?uses\s*:\s*["']?michaelbrewer/keenrule(?:@|/|\s|$)|michaelbrewer/keenrule/[^\s"']*keenrule(?:\.gitlab-ci)?\.ya?ml)"#,
            ),
            ci_test_cmd: compile(
                r"(?i)\b(?:cargo\s+(?:test|nextest)|(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?test(?::|\b)|pytest|python3?\s+-m\s+(?:pytest|unittest)|go\s+test|vitest|jest|playwright\s+test|cypress\s+run|mvn\s+(?:test|verify)|(?:\./)?gradlew?\s+(?:test|check)|dotnet\s+test|rspec|bundle\s+exec\s+(?:rspec|rake\s+test)|phpunit|pest|swift\s+test|ctest|bats|make\s+test|terraform\s+test|tofu\s+test|node\s+--test)\b",
            ),
            ci_install_cmd: compile(
                r"(?i)\b(?:(?:uv\s+)?pip3?\s+install|npm\s+(?:install|ci)|pnpm\s+install|yarn\s+(?:install|add)|apt(?:-get)?\s+install|brew\s+install)\b",
            ),
            pr_trigger: compile(r"\bpull_request\b"),
            deploy_cmd: compile(
                r"(?i)\b(?:terraform\s+apply|tofu\s+apply|kubectl\s+apply|wrangler\s+deploy|vercel\s+--prod)\b",
            ),
            tf_root_block: compile(
                r#"\b(?:provider\s+"[^"]+"\s*\{|backend\s+"[^"]+"\s*\{|cloud\s*\{)"#,
            ),
            tf_cloud_block: compile(r"\bcloud\s*\{"),
            tf_backend_block: compile(r#"\bbackend\s+"([^"]+)"\s*\{"#),
            tf_s3_lockfile: compile(r"\buse_lockfile\s*=\s*true\b"),
            tf_s3_dynamodb: compile(r"\bdynamodb_table\s*="),
        }
    })
}

#[derive(Default)]
struct ScannedRepo {
    languages: BTreeSet<String>,
    subprojects: BTreeSet<String>,
    code_files: Vec<String>,
    test_files: Vec<String>,
    inline_test_candidates: Vec<String>,
    /// Single-pass loaded contents for CI workflows, Dockerfiles, and YAML files.
    ci_yaml_contents: BTreeMap<String, String>,
    ci_workflow_files: BTreeSet<String>,
    ci_or_container_files: BTreeSet<String>,
    yaml_files: BTreeSet<String>,
    package_json_dirs: BTreeSet<String>,
    pyproject_dirs: BTreeSet<String>,
    go_mod_dirs: BTreeSet<String>,
    cargo_toml_dirs: BTreeSet<String>,
    /// Comment-stripped `.tf` file contents grouped by parent directory.
    tf_by_dir: BTreeMap<String, Vec<String>>,
    /// Directories representing root Terraform configurations (excluding reusable child modules).
    root_tf_dirs: BTreeSet<String>,
    has_sql_files: bool,
    sql_migration_dirs: BTreeSet<String>,
    truncated: bool,
}

/// Assess static local repository readiness for safe AI coding agent workflows.
/// Runs strictly offline: uses `git ls-files` inside git repositories or a bounded walk otherwise.
pub fn assess_repo(
    root: &Path,
    cfg: &Config,
    registry: &LanguageRegistry,
    config_path: Option<&Path>,
) -> ReadinessReport {
    let started = Instant::now();
    let repo_name = derive_repo_name(root);
    let git_root = find_git_ancestor(root);
    let scanned = scan_repo(root, git_root.as_deref(), cfg, registry);
    let mut steps: Vec<RankedStep> = Vec::new();

    let has_keenrule_toml = config_path.is_some_and(Path::is_file)
        || root.join(".keenrule.toml").is_file()
        || git_root.as_deref().is_some_and(|gr| gr.join(".keenrule.toml").is_file());

    // 1. Agent Containment
    let agent = assess_agent_containment(root, git_root.as_deref(), has_keenrule_toml, &mut steps);
    // 2. Secret & State Hygiene
    let has_terraform = scanned.languages.contains("terraform") || !scanned.tf_by_dir.is_empty();
    let secret_hygiene =
        assess_secret_state_hygiene(root, git_root.as_deref(), has_terraform, &mut steps);
    // 3. Verification Loop
    let verification = assess_verification_loop(
        root,
        git_root.as_deref(),
        cfg,
        registry,
        has_keenrule_toml,
        &scanned,
        &mut steps,
    );
    // 4. CI Gate Integrity
    let ci_gate = assess_ci_gate_integrity(
        root,
        git_root.as_deref(),
        verification.total_code_scopes == 0,
        &scanned,
        &mut steps,
    );
    // 5. Reproducibility
    let repro = assess_reproducibility(root, git_root.as_deref(), &scanned, &mut steps);
    // 6. Stack-Conditional Operational Signals (advisory only, never Fail)
    let ops = assess_operational_signals(&scanned, &mut steps);

    // 4-Tier Gate Model (concrete prerequisites, not a 0-100 score)
    let tier0_failed = secret_hygiene.failed
        || verification.zero_tests_in_code_repo
        || agent.has_permission_bypass;

    let tests_prereq_met =
        verification.total_code_scopes == 0 || verification.has_any_tests || scanned.truncated;

    let tier1_met = !tier0_failed
        && agent.has_keenrule_hook
        && secret_hygiene.gitignore_bare_ok
        && tests_prereq_met;

    let ci_tests_ok = ci_gate.ci_runs_tests || verification.total_code_scopes == 0;
    let tier2_met = tier1_met
        && ci_gate.has_pr_ci
        && ci_tests_ok
        && ci_gate.ci_runs_keenrule
        && ci_gate.keen008_errors == 0
        && repro.lockfiles_ok
        && agent.claude_deny_ok;

    // Sandbox stays advisory; all other containment, secret hygiene, verification (incl. diff_size),
    // and CODEOWNERS checks gate Tier 3.
    let tier3_met = tier2_met
        && secret_hygiene.pillar.status == PillarStatus::Pass
        && ci_gate.has_codeowners
        && cfg.checks.diff_size
        && agent.non_advisory_ok
        && matches!(
            verification.pillar.status,
            PillarStatus::Pass | PillarStatus::NotApplicable
        );

    let tier: u8 = if tier3_met {
        3
    } else if tier2_met {
        2
    } else if tier1_met {
        1
    } else {
        0
    };
    let (tier_label, autonomy_guidance) = tier_metadata(tier);

    steps.sort_by_key(|s| s.rank);
    let mut seen_steps: HashSet<(&'static str, String)> = HashSet::new();
    let next_steps: Vec<NextStep> = steps
        .into_iter()
        .filter(|s| seen_steps.insert((s.pillar, s.title.clone())))
        .take(3)
        .enumerate()
        .map(|(idx, s)| NextStep {
            priority: (idx + 1) as u8,
            pillar: s.pillar.to_string(),
            title: s.title,
            command: s.command,
        })
        .collect();

    ReadinessReport {
        schema_version: "1.0".to_string(),
        tool: "keenrule".to_string(),
        repo_name,
        elapsed_ms: started.elapsed().as_millis(),
        tier,
        tier_label: tier_label.to_string(),
        autonomy_guidance: autonomy_guidance.to_string(),
        languages_detected: scanned.languages.into_iter().collect(),
        subprojects_detected: scanned.subprojects.into_iter().collect(),
        pillars: vec![
            agent.pillar,
            secret_hygiene.pillar,
            verification.pillar,
            ci_gate.pillar,
            repro.pillar,
            ops,
        ],
        next_steps,
        unverifiable_locally: UNVERIFIABLE_LOCALLY.iter().map(|s| (*s).to_string()).collect(),
    }
}

/// Render a concise, human-readable terminal report matching the CLI contract.
pub fn render_human(report: &ReadinessReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "keenrule readiness — Tier {}: {} ({}ms)",
        report.tier, report.tier_label, report.elapsed_ms
    );
    let _ = writeln!(out, "Guidance: {}", report.autonomy_guidance);
    out.push_str("\nPillars:\n");

    for pillar in &report.pillars {
        let tag = match pillar.status {
            PillarStatus::Pass => "PASS",
            PillarStatus::Warn => "WARN",
            PillarStatus::Fail => "FAIL",
            PillarStatus::NotApplicable => "N/A ",
        };
        let _ = writeln!(out, "  [{tag}] {}", pillar.name);
        for check in &pillar.checks {
            let mark = match check.status {
                PillarStatus::Pass => "ok  ",
                PillarStatus::Warn => "warn",
                PillarStatus::Fail => "fail",
                PillarStatus::NotApplicable => "n/a ",
            };
            let _ = writeln!(out, "         [{mark}] {}", check.summary);
        }
    }

    if report.next_steps.is_empty() {
        out.push_str("\nNext steps (top 3):\n  None — all local readiness checks pass.\n");
    } else {
        out.push_str("\nNext steps (top 3):\n");
        for step in &report.next_steps {
            let _ = writeln!(
                out,
                "  {}. [{}] {}",
                step.priority, step.pillar, step.title
            );
            let _ = writeln!(out, "     -> {}", step.command);
        }
    }

    out.push_str("\nUnverifiable locally (check in SCM / Cloud / Keenrule Cloud):\n");
    for item in &report.unverifiable_locally {
        let _ = writeln!(out, "  - {item}");
    }

    out
}

fn tier_metadata(tier: u8) -> (&'static str, &'static str) {
    match tier {
        0 => (
            "Unsafe for Autonomous Agents",
            "Interactive human-approved edits only. Fix containment and add at least a smoke test harness before granting agent autonomy.",
        ),
        1 => (
            "Guarded Local Editing",
            "Safe for supervised local Claude Code sessions with PreToolUse + Stop hooks. Add PR CI gates before unattended runs.",
        ),
        2 => (
            "PR-Gated Agent Workflow",
            "Safe for PR-based agent workflows with human PR review and CI enforcement.",
        ),
        _ => (
            "Hardened Repo Posture",
            "Strong local repo posture for structured AI-DLC / autonomous PR workflows (still verify branch protection and runtime controls externally).",
        ),
    }
}

fn derive_repo_name(root: &Path) -> String {
    root.canonicalize()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .or_else(|| root.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "repo".to_string())
}

fn make_check(
    id: impl Into<String>,
    status: PillarStatus,
    summary: impl Into<String>,
    remediation: Option<String>,
) -> ReadinessCheck {
    ReadinessCheck {
        id: id.into(),
        status,
        passed: matches!(status, PillarStatus::Pass | PillarStatus::NotApplicable),
        summary: summary.into(),
        remediation,
    }
}

fn aggregate_status(checks: &[ReadinessCheck]) -> PillarStatus {
    if checks.is_empty() || checks.iter().all(|c| c.status == PillarStatus::NotApplicable) {
        return PillarStatus::NotApplicable;
    }
    if checks.iter().any(|c| c.status == PillarStatus::Fail) {
        return PillarStatus::Fail;
    }
    if checks.iter().any(|c| c.status == PillarStatus::Warn) {
        return PillarStatus::Warn;
    }
    PillarStatus::Pass
}

fn read_bounded(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_READ_BYTES {
        return None;
    }
    fs::read_to_string(path).ok()
}

fn normalize_rel(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

fn search_roots<'a>(root: &'a Path, git_root: Option<&'a Path>) -> Vec<&'a Path> {
    let mut roots = vec![root];
    if let Some(gr) = git_root
        && gr != root
    {
        roots.push(gr);
    }
    roots
}

fn scan_repo(
    root: &Path,
    git_root: Option<&Path>,
    cfg: &Config,
    registry: &LanguageRegistry,
) -> ScannedRepo {
    let mut out = ScannedRepo::default();
    let mut ignore_dirs: HashSet<&str> = config::default_ignore_dirs().iter().copied().collect();
    ignore_dirs.insert(".terraform");

    // Inside git repos, use `git ls-files` with no depth or 5,000-file cutoff so deep Java/Kotlin
    // packages and large monorepos are scanned completely.
    let git_files = git_root.and_then(|_| git::list_non_ignored_files(root));

    if let Some(files) = git_files {
        for rel_str in files {
            if rel_str.split('/').any(|seg| ignore_dirs.contains(seg))
                || checks::is_ignored(&rel_str, &[], &cfg.ignore)
            {
                continue;
            }
            let abs = root.join(&rel_str);
            if !abs.is_file() {
                continue;
            }
            record_file(root, &abs, &rel_str, registry, &mut out);
        }
    } else {
        // Non-git fallback: check top-level workflows directly and walk with depth 16 / 5,000 cap.
        let workflows_dir = root.join(".github").join("workflows");
        if let Ok(entries) = fs::read_dir(&workflows_dir) {
            for entry in entries.flatten() {
                if let Ok(ft) = entry.file_type()
                    && ft.is_file()
                    && let Some(name) = entry.file_name().to_str()
                {
                    let rel = format!(".github/workflows/{name}");
                    if ci_sec::is_github_actions_path(&rel)
                        && !checks::is_ignored(&rel, &[], &cfg.ignore)
                    {
                        record_file(root, &entry.path(), &rel, registry, &mut out);
                    }
                }
            }
        }
        for name in [".gitlab-ci.yml", ".gitlab-ci.yaml"] {
            let p = root.join(name);
            if p.is_file() && !checks::is_ignored(name, &[], &cfg.ignore) {
                record_file(root, &p, name, registry, &mut out);
            }
        }

        let walker = WalkDir::new(root)
            .max_depth(MAX_NON_GIT_WALK_DEPTH)
            .follow_links(false)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(|entry| {
                if entry.depth() == 0 {
                    return true;
                }
                if let Some(name) = entry.file_name().to_str()
                    && ignore_dirs.contains(name)
                {
                    return false;
                }
                if let Ok(rel) = entry.path().strip_prefix(root) {
                    let rel_str = normalize_rel(rel);
                    if checks::is_ignored(&rel_str, &[], &cfg.ignore) {
                        return false;
                    }
                }
                true
            });

        let mut scanned_files = 0usize;
        for entry in walker.flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let Ok(rel) = path.strip_prefix(root) else {
                continue;
            };
            let rel_str = normalize_rel(rel);
            if checks::is_ignored(&rel_str, &[], &cfg.ignore) {
                continue;
            }
            if scanned_files >= MAX_NON_GIT_SCANNED_FILES {
                out.truncated = true;
                break;
            }
            scanned_files += 1;
            record_file(root, path, &rel_str, registry, &mut out);
        }

        // Ensure root manifests are recorded even if a non-git walk hit MAX_NON_GIT_SCANNED_FILES.
        if root.join("package.json").is_file() {
            out.package_json_dirs.insert(String::new());
        }
        if root.join("pyproject.toml").is_file() {
            out.pyproject_dirs.insert(String::new());
        }
        if root.join("go.mod").is_file() {
            out.go_mod_dirs.insert(String::new());
        }
        if root.join("Cargo.toml").is_file() {
            out.cargo_toml_dirs.insert(String::new());
        }
    }

    // Identify root Terraform configurations once from single-pass comment-stripped HCL contents.
    let tf_root_re = &regexes().tf_root_block;
    for (dir_rel, contents) in &out.tf_by_dir {
        if dir_rel
            .split('/')
            .any(|seg| seg.eq_ignore_ascii_case("modules"))
        {
            continue;
        }
        if contents.iter().any(|clean| tf_root_re.is_match(clean)) {
            out.root_tf_dirs.insert(dir_rel.clone());
        }
    }

    out
}

fn record_file(
    _root: &Path,
    abs_path: &Path,
    rel_str: &str,
    registry: &LanguageRegistry,
    out: &mut ScannedRepo,
) {
    let rel_path = Path::new(rel_str);
    let parent_dir = rel_path.parent().map(normalize_rel).unwrap_or_default();
    let Some(name) = rel_path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let lower = name.to_ascii_lowercase();

    if let Some(spec) = registry.for_path(abs_path) {
        out.languages.insert(spec.id.clone());
        out.code_files.push(rel_str.to_string());
        if spec.is_test_file(rel_str) {
            out.test_files.push(rel_str.to_string());
        } else if spec.inline_tests {
            out.inline_test_candidates.push(rel_str.to_string());
        }
    }

    if wizard::is_subproject_manifest(name) && !parent_dir.is_empty() {
        out.subprojects.insert(parent_dir.clone());
    }

    match name {
        "package.json" => {
            out.package_json_dirs.insert(parent_dir.clone());
        }
        "pyproject.toml" => {
            out.pyproject_dirs.insert(parent_dir.clone());
        }
        "go.mod" => {
            out.go_mod_dirs.insert(parent_dir.clone());
        }
        "Cargo.toml" => {
            out.cargo_toml_dirs.insert(parent_dir.clone());
        }
        _ => {}
    }

    if lower.ends_with(".tf") {
        let stripped = read_bounded(abs_path)
            .map(|raw| parse::strip_comments(&raw, CommentStyle::Hcl))
            .unwrap_or_default();
        out.tf_by_dir.entry(parent_dir.clone()).or_default().push(stripped);
    }

    if lower.ends_with(".sql") {
        out.has_sql_files = true;
        if is_sql_migration_path(rel_str) {
            out.sql_migration_dirs.insert(parent_dir);
        }
    }

    let is_workflow = ci_sec::is_ci_workflow_path(rel_str);
    let is_dockerfile = ci_sec::is_dockerfile_path(rel_str);
    let is_non_workflow_yaml = (lower.ends_with(".yml") || lower.ends_with(".yaml")) && !is_workflow;

    if is_workflow || is_dockerfile {
        if is_workflow {
            out.ci_workflow_files.insert(rel_str.to_string());
        }
        out.ci_or_container_files.insert(rel_str.to_string());
        if !out.ci_yaml_contents.contains_key(rel_str)
            && let Some(content) = read_bounded(abs_path)
        {
            out.ci_yaml_contents.insert(rel_str.to_string(), content);
        }
    } else if is_non_workflow_yaml && lower != "pnpm-lock.yaml" {
        // Only retain YAML files in memory when they are actual Kubernetes manifests.
        if !out.ci_yaml_contents.contains_key(rel_str)
            && let Some(content) = read_bounded(abs_path)
            && ci_sec::has_k8s_markers(&content)
        {
            out.ci_or_container_files.insert(rel_str.to_string());
            out.yaml_files.insert(rel_str.to_string());
            out.ci_yaml_contents.insert(rel_str.to_string(), content);
        }
    }
}

fn is_sql_migration_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    lower.split('/').any(|seg| {
        matches!(
            seg,
            "migrations" | "migration" | "migrate" | "alembic" | "flyway" | "liquibase" | "drizzle"
        )
    })
}

// ---------------------------------------------------------------------------
// Pillar 1: Agent Containment
// ---------------------------------------------------------------------------

struct AgentOutcome {
    pillar: PillarResult,
    has_keenrule_hook: bool,
    has_permission_bypass: bool,
    claude_deny_ok: bool,
    non_advisory_ok: bool,
}

fn assess_agent_containment(
    root: &Path,
    git_root: Option<&Path>,
    has_keenrule_toml: bool,
    steps: &mut Vec<RankedStep>,
) -> AgentOutcome {
    let mut checks = Vec::new();
    let roots = search_roots(root, git_root);
    let mut bypasses: Vec<String> = Vec::new();
    let mut claude_hooks_disabled = false;
    // Cache `.claude/settings.json` parsed values once per search root (avoids re-reading).
    let mut claude_docs: Vec<(&Path, Option<Value>)> = Vec::new();

    for base in &roots {
        for rel in BYPASS_CONFIG_FILES {
            let Some(raw) = read_bounded(&base.join(rel)) else {
                continue;
            };
            let found = if *rel == ".claude/settings.json" {
                let parsed = agent_cfg::parse_jsonc(&raw);
                let hits = agent_cfg::active_permission_bypasses_from_doc(parsed.as_ref());
                claude_docs.push((base, parsed));
                hits
            } else {
                agent_cfg::active_permission_bypasses(rel, &raw)
            };
            if (*rel == ".claude/settings.json" || *rel == ".claude/settings.local.json")
                && found.iter().any(|l| l.contains("disableAllHooks"))
            {
                claude_hooks_disabled = true;
            }
            for label in found {
                let entry = format!("{rel}: {label}");
                if !bypasses.contains(&entry) {
                    bypasses.push(entry);
                }
            }
        }
    }

    // 1a. Installed Keenrule agent / git hooks (checking both `root` and `git_root`, plus worktree commondir)
    let mut installed_targets: Vec<&'static str> = Vec::new();
    for base in &roots {
        for (rel, label) in AGENT_HOOK_FILES {
            if installed_targets.contains(label) {
                continue;
            }
            if *rel == ".claude/settings.json" {
                if claude_hooks_disabled {
                    continue;
                }
                if claude_docs
                    .iter()
                    .find(|(p, _)| p == base)
                    .and_then(|(_, v)| v.as_ref())
                    .is_some_and(value_invokes_keenrule_hook)
                {
                    installed_targets.push(*label);
                }
                continue;
            }
            if let Some(raw) = read_bounded(&base.join(rel))
                && agent_cfg::parse_jsonc(&raw)
                    .as_ref()
                    .is_some_and(value_invokes_keenrule_hook)
            {
                installed_targets.push(*label);
            }
        }
        if !installed_targets.contains(&"git")
            && let Ok(Some(git_hooks_dir)) = hooks::resolve_git_hooks_dir(base)
            && let Some(raw) = read_bounded(&git_hooks_dir.join("pre-commit"))
            && pre_commit_invokes_keenrule(&raw)
        {
            installed_targets.push("git");
        }
    }

    let has_keenrule_hook = !installed_targets.is_empty();
    if has_keenrule_hook {
        checks.push(make_check(
            "keenrule-hooks",
            PillarStatus::Pass,
            format!("Keenrule hooks configured ({})", installed_targets.join(", ")),
            None,
        ));
    } else {
        let target = suggested_hook_target(&roots);
        let cmd = format!("keenrule hooks install --target {target}");
        checks.push(make_check(
            "keenrule-hooks",
            PillarStatus::Warn,
            "No Keenrule agent or git hooks detected",
            Some(format!("Run `{cmd}` (or `--target all`).")),
        ));
        push_step(
            steps,
            RANK_KEENRULE_HOOKS,
            "agent-containment",
            "Install Keenrule PreToolUse + Stop hooks",
            cmd,
        );
    }

    // 1b. Permission bypasses across agent configs
    let has_permission_bypass = !bypasses.is_empty();
    if has_permission_bypass {
        let rem =
            "Remove bypassPermissions / dontAsk / Bash(*) / disableAllHooks from agent settings.";
        checks.push(make_check(
            "permission-bypasses",
            PillarStatus::Fail,
            format!("Active permission bypass(es): {}", bypasses.join("; ")),
            Some(rem.to_string()),
        ));
        push_step(
            steps,
            RANK_PERMISSION_BYPASS,
            "agent-containment",
            "Remove active permission bypasses from agent config",
            rem,
        );
    } else {
        checks.push(make_check(
            "permission-bypasses",
            PillarStatus::Pass,
            "No active permission bypasses in agent config",
            None,
        ));
    }

    // 1c. Claude Code `.claude/settings.json` permissions.deny + advisory sandbox.enabled
    let mut claude_deny_ok = true;
    if !claude_docs.is_empty() {
        let has_env_deny = claude_docs
            .iter()
            .filter_map(|(_, v)| v.as_ref())
            .any(claude_settings_denies_sensitive);
        if has_env_deny {
            checks.push(make_check(
                "claude-permissions-deny",
                PillarStatus::Pass,
                ".claude/settings.json denies sensitive files via permissions.deny",
                None,
            ));
        } else {
            claude_deny_ok = false;
            let cmd = "keenrule hooks install --target claude --harden-claude";
            checks.push(make_check(
                "claude-permissions-deny",
                PillarStatus::Warn,
                ".claude/settings.json has no permissions.deny rule covering .env files",
                Some(format!(
                    "Run `{cmd}` (or add Read(.env)/Read(.env.*) to permissions.deny in .claude/settings.json)."
                )),
            ));
            push_step(
                steps,
                RANK_CLAUDE_DENY,
                "agent-containment",
                "Add permissions.deny rules for sensitive files in .claude/settings.json",
                cmd,
            );
        }

        let sandbox_enabled = claude_docs
            .iter()
            .filter_map(|(_, v)| v.as_ref())
            .any(|v| {
                v.get("sandbox")
                    .and_then(|s| s.get("enabled"))
                    .and_then(Value::as_bool)
                    == Some(true)
            });
        if sandbox_enabled {
            checks.push(make_check(
                "claude-sandbox",
                PillarStatus::Pass,
                ".claude/settings.json enables OS-level Bash sandboxing (sandbox.enabled: true)",
                None,
            ));
        } else {
            let cmd = r#"Add "sandbox": { "enabled": true } to .claude/settings.json"#;
            checks.push(make_check(
                "claude-sandbox",
                PillarStatus::Warn,
                ".claude/settings.json does not set sandbox.enabled: true (advisory)",
                Some(format!("{cmd} to confine agent shell commands.")),
            ));
            push_step(
                steps,
                RANK_CLAUDE_SANDBOX,
                "agent-containment",
                "Enable OS-level Bash sandboxing in .claude/settings.json",
                cmd,
            );
        }
    }

    // 1d. Concise CLAUDE.md or AGENTS.md (<=300 lines, non-whitespace; falls back to git_root)
    let mut doc_stats: Vec<(&str, usize)> = Vec::new();
    for base in &roots {
        for name in ["CLAUDE.md", "AGENTS.md"] {
            if let Some(raw) = read_bounded(&base.join(name)) {
                let lines = if raw.trim().is_empty() {
                    0
                } else {
                    raw.lines().count()
                };
                doc_stats.push((name, lines));
            }
        }
        if !doc_stats.is_empty() {
            break;
        }
    }
    if doc_stats.is_empty() {
        let cmd = if !has_keenrule_toml {
            "keenrule init --detect --agents-md"
        } else {
            "Document build, test, and lint commands concisely in AGENTS.md or CLAUDE.md (<=300 lines)"
        };
        checks.push(make_check(
            "agent-instructions",
            PillarStatus::Warn,
            "No CLAUDE.md or AGENTS.md found",
            Some(format!(
                "Add a concise CLAUDE.md or AGENTS.md (<={MAX_AGENT_DOC_LINES} lines), or run `keenrule init --detect --agents-md`."
            )),
        ));
        push_step(
            steps,
            RANK_INSTRUCTIONS,
            "agent-containment",
            "Add concise CLAUDE.md or AGENTS.md (<=300 lines)",
            cmd,
        );
    } else if let Some((name, lines)) = doc_stats
        .iter()
        .find(|(_, lines)| *lines == 0 || *lines > MAX_AGENT_DOC_LINES)
    {
        let msg = if *lines == 0 {
            format!("{name} is empty")
        } else {
            format!("{name} is {lines} lines (>{MAX_AGENT_DOC_LINES}); keep agent instructions concise")
        };
        let rem = format!(
            "Keep {name} non-empty and concise (<={MAX_AGENT_DOC_LINES} lines), focused on build/test/lint commands."
        );
        checks.push(make_check(
            "agent-instructions",
            PillarStatus::Warn,
            msg,
            Some(rem.clone()),
        ));
        push_step(
            steps,
            RANK_INSTRUCTIONS,
            "agent-containment",
            "Populate or trim CLAUDE.md / AGENTS.md (<=300 lines)",
            rem,
        );
    } else {
        let desc = doc_stats
            .iter()
            .map(|(n, l)| format!("{n} ({l} lines)"))
            .collect::<Vec<_>>()
            .join(", ");
        checks.push(make_check(
            "agent-instructions",
            PillarStatus::Pass,
            format!("Concise agent instructions present: {desc}"),
            None,
        ));
    }

    let non_advisory_ok = checks
        .iter()
        .filter(|c| c.id != "claude-sandbox")
        .all(|c| matches!(c.status, PillarStatus::Pass | PillarStatus::NotApplicable));
    let status = aggregate_status(&checks);
    AgentOutcome {
        pillar: PillarResult {
            id: "agent-containment".to_string(),
            name: "Agent Containment".to_string(),
            status,
            checks,
        },
        has_keenrule_hook,
        has_permission_bypass,
        claude_deny_ok,
        non_advisory_ok,
    }
}

fn suggested_hook_target(roots: &[&Path]) -> String {
    let mut ai_agents: BTreeSet<String> = BTreeSet::new();
    for base in roots {
        for agent in wizard::detect_agents(base) {
            if agent != "git" {
                ai_agents.insert(agent);
            }
        }
    }
    match ai_agents.len() {
        0 => "claude".to_string(),
        1 => ai_agents.into_iter().next().unwrap_or_else(|| "claude".into()),
        _ => "all".to_string(),
    }
}

fn value_invokes_keenrule_hook(val: &Value) -> bool {
    let re = &regexes().keenrule_hook_cmd;
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                if matches!(k.as_str(), "command" | "bash" | "powershell")
                    && v.as_str().is_some_and(|s| re.is_match(s))
                {
                    return true;
                }
                if value_invokes_keenrule_hook(v) {
                    return true;
                }
            }
            false
        }
        Value::Array(items) => items.iter().any(value_invokes_keenrule_hook),
        _ => false,
    }
}

fn pre_commit_invokes_keenrule(raw: &str) -> bool {
    let re = &regexes().keenrule_ci_cmd;
    raw.lines().any(|line| {
        let trimmed = line.trim();
        !trimmed.starts_with('#') && re.is_match(trimmed)
    })
}

fn claude_settings_denies_sensitive(val: &Value) -> bool {
    val.get("permissions")
        .and_then(|p| p.get("deny"))
        .and_then(Value::as_array)
        .is_some_and(|entries| {
            entries
                .iter()
                .filter_map(Value::as_str)
                .any(is_env_read_deny_rule)
        })
}

fn is_env_read_deny_rule(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    let target = if let Some(inner) = lower
        .strip_prefix("read(")
        .and_then(|s| s.strip_suffix(')'))
    {
        inner.trim()
    } else if !lower.contains('(') {
        lower.as_str()
    } else {
        return false;
    };
    let clean = target.trim_matches(['"', '\'']).replace('\\', "/");
    let base = clean.rsplit('/').next().unwrap_or(&clean);
    if !base.contains(".env") {
        return false;
    }
    if let Some(suffix) = base.strip_prefix(".env.") {
        let is_example = matches!(suffix, "example" | "sample" | "template")
            || suffix.ends_with(".example")
            || suffix.ends_with(".sample")
            || suffix.ends_with(".template");
        return !is_example;
    }
    true
}

// ---------------------------------------------------------------------------
// Pillar 2: Secret & State Hygiene
// ---------------------------------------------------------------------------

struct SecretHygieneOutcome {
    pillar: PillarResult,
    gitignore_bare_ok: bool,
    failed: bool,
}

fn assess_secret_state_hygiene(
    root: &Path,
    git_root: Option<&Path>,
    has_terraform: bool,
    steps: &mut Vec<RankedStep>,
) -> SecretHygieneOutcome {
    let mut checks = Vec::new();

    // 2a. Combine .gitignore files from git root down to `root` so subdir .gitignore files
    // extend rather than shadow the repository root's .gitignore.
    let combined_gitignore = read_combined_gitignore(root, git_root);
    let gitignore_bare_ok = match combined_gitignore {
        None => {
            let (title, cmd) = missing_gitignore_step(has_terraform);
            checks.push(make_check(
                "gitignore-hygiene",
                PillarStatus::Fail,
                "No .gitignore found (secrets like .env may be accidentally committed)",
                Some(format!("{title}.")),
            ));
            push_step(steps, RANK_GITIGNORE_MISSING, "secret-state-hygiene", title, cmd);
            false
        }
        Some(content) => {
            let env_bare = gitignore_ignores_sample(&content, ".env");
            let env_variants = gitignore_ignores_sample(&content, ".env.local");
            let tf_bare = !has_terraform || gitignore_ignores_sample(&content, "terraform.tfstate");
            let tf_backup =
                !has_terraform || gitignore_ignores_sample(&content, "terraform.tfstate.backup");

            if !env_bare || !tf_bare {
                let mut missing = Vec::new();
                if !env_bare {
                    missing.push(".env / .env*");
                }
                if !tf_bare {
                    missing.push("*.tfstate*");
                }
                let (title, cmd) = missing_gitignore_step(has_terraform);
                checks.push(make_check(
                    "gitignore-hygiene",
                    PillarStatus::Fail,
                    format!(".gitignore does not ignore {}", missing.join(" or ")),
                    Some(format!("Add {} patterns to .gitignore.", missing.join(" and "))),
                ));
                push_step(steps, RANK_GITIGNORE_MISSING, "secret-state-hygiene", title, cmd);
                false
            } else if !env_variants || !tf_backup {
                let mut partial = Vec::new();
                if !env_variants {
                    partial.push(".env.* variants (e.g. .env.local, .env.production)");
                }
                if !tf_backup {
                    partial.push("*.tfstate.* backups");
                }
                let cmd = if has_terraform {
                    "printf '\\n.env.*\\n!.env.example\\n*.tfstate.*\\n' >> .gitignore"
                } else {
                    "printf '\\n.env.*\\n!.env.example\\n' >> .gitignore"
                };
                checks.push(make_check(
                    "gitignore-hygiene",
                    PillarStatus::Warn,
                    format!(
                        ".gitignore covers base entries but does not ignore {}",
                        partial.join(" or ")
                    ),
                    Some(format!("Add {} to .gitignore.", partial.join(" and "))),
                ));
                push_step(
                    steps,
                    RANK_GITIGNORE_PARTIAL,
                    "secret-state-hygiene",
                    "Expand .gitignore to cover .env.* (and *.tfstate.*) variants",
                    cmd,
                );
                true
            } else {
                let summary = if has_terraform {
                    ".gitignore covers .env / .env* and *.tfstate* files"
                } else {
                    ".gitignore covers .env / .env* files"
                };
                checks.push(make_check(
                    "gitignore-hygiene",
                    PillarStatus::Pass,
                    summary,
                    None,
                ));
                true
            }
        }
    };

    // 2b. Single `git ls-files` check against `git_root` so subdir runs still catch repo-root secrets
    if let Some(gr) = git_root {
        match git::list_tracked_files(gr) {
            Some(files) => {
                let tracked_sensitive: Vec<String> = files
                    .into_iter()
                    .filter(|p| is_sensitive_tracked_file(p))
                    .collect();
                if tracked_sensitive.is_empty() {
                    checks.push(make_check(
                        "tracked-sensitive-files",
                        PillarStatus::Pass,
                        "No .env or *.tfstate files tracked in git",
                        None,
                    ));
                } else {
                    let preview = tracked_sensitive
                        .iter()
                        .take(5)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ");
                    let rm_args = tracked_sensitive
                        .iter()
                        .take(3)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(" ");
                    checks.push(make_check(
                        "tracked-sensitive-files",
                        PillarStatus::Fail,
                        format!("Tracked sensitive file(s) in git: {preview}"),
                        Some(
                            "Run `git rm --cached <file>`, add patterns to .gitignore, and rotate any exposed secrets."
                                .to_string(),
                        ),
                    ));
                    push_step(
                        steps,
                        RANK_TRACKED_SECRETS,
                        "secret-state-hygiene",
                        "Untrack committed secret/state files and rotate exposed credentials",
                        format!("git rm --cached {rm_args}"),
                    );
                }
            }
            None => {
                checks.push(make_check(
                    "tracked-sensitive-files",
                    PillarStatus::NotApplicable,
                    "Skipped git tracked-file check (`git ls-files` unavailable)",
                    None,
                ));
            }
        }
    } else {
        checks.push(make_check(
            "tracked-sensitive-files",
            PillarStatus::NotApplicable,
            "Not a git repository (skipped git tracked-file check)",
            None,
        ));
    }

    let status = aggregate_status(&checks);
    let failed = status == PillarStatus::Fail;
    SecretHygieneOutcome {
        pillar: PillarResult {
            id: "secret-state-hygiene".to_string(),
            name: "Secret & State Hygiene".to_string(),
            status,
            checks,
        },
        gitignore_bare_ok,
        failed,
    }
}

fn missing_gitignore_step(has_terraform: bool) -> (&'static str, &'static str) {
    if has_terraform {
        (
            "Ignore .env* and *.tfstate* files in .gitignore",
            "printf '\\n.env\\n.env.*\\n!.env.example\\n*.tfstate\\n*.tfstate.*\\n' >> .gitignore",
        )
    } else {
        (
            "Ignore .env* files in .gitignore",
            "printf '\\n.env\\n.env.*\\n!.env.example\\n' >> .gitignore",
        )
    }
}

fn find_git_ancestor(root: &Path) -> Option<PathBuf> {
    let mut cur = Some(root);
    while let Some(dir) = cur {
        if dir.join(".git").exists() {
            return Some(dir.to_path_buf());
        }
        cur = dir.parent();
    }
    None
}

fn read_combined_gitignore(root: &Path, git_root: Option<&Path>) -> Option<String> {
    let mut dirs = Vec::new();
    if let Some(gr) = git_root {
        let mut cur = Some(root);
        while let Some(dir) = cur {
            dirs.push(dir.to_path_buf());
            if dir == gr {
                break;
            }
            cur = dir.parent();
        }
        dirs.reverse();
    } else {
        dirs.push(root.to_path_buf());
    }

    let mut combined = String::new();
    let mut found_any = false;
    for dir in dirs {
        if let Some(raw) = read_bounded(&dir.join(".gitignore")) {
            found_any = true;
            if !combined.is_empty() && !combined.ends_with('\n') {
                combined.push('\n');
            }
            combined.push_str(&raw);
        }
    }
    found_any.then_some(combined)
}

/// Evaluate `.gitignore` lines in order against a representative filename (such as `.env`,
/// `.env.local`, `terraform.tfstate`, or `terraform.tfstate.backup`).
fn gitignore_ignores_sample(content: &str, sample: &str) -> bool {
    let mut ignored = false;
    for raw in content.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (negated, pat) = match trimmed.strip_prefix('!') {
            Some(rest) => (true, rest.trim()),
            None => (false, trimmed),
        };
        if pat.ends_with('/') {
            continue;
        }
        let norm = pat.trim_start_matches("**/").trim_start_matches('/');
        if !norm.is_empty() && !norm.contains('/') && policy::path_matches_glob(norm, sample) {
            ignored = !negated;
        }
    }
    ignored
}

fn is_sensitive_tracked_file(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    let base = norm.rsplit('/').next().unwrap_or(&norm).to_ascii_lowercase();

    if base == ".env" {
        return true;
    }
    if let Some(suffix) = base.strip_prefix(".env.") {
        let is_example = matches!(suffix, "example" | "sample" | "template")
            || suffix.ends_with(".example")
            || suffix.ends_with(".sample")
            || suffix.ends_with(".template");
        return !is_example;
    }

    if base.ends_with(".tfstate") || base.ends_with(".tfstate.backup") {
        return true;
    }
    if let Some(idx) = base.find(".tfstate.") {
        let after = &base[idx + ".tfstate.".len()..];
        return !matches!(after, "example" | "sample" | "template");
    }

    false
}

// ---------------------------------------------------------------------------
// Pillar 3: Verification Loop
// ---------------------------------------------------------------------------

struct VerificationOutcome {
    pillar: PillarResult,
    total_code_scopes: usize,
    has_any_tests: bool,
    zero_tests_in_code_repo: bool,
}

fn assess_verification_loop(
    root: &Path,
    git_root: Option<&Path>,
    cfg: &Config,
    registry: &LanguageRegistry,
    has_keenrule_toml: bool,
    scanned: &ScannedRepo,
    steps: &mut Vec<RankedStep>,
) -> VerificationOutcome {
    let mut checks = Vec::new();

    // 3a. Test harness across detected subprojects (or root)
    let subprojects: Vec<&String> = scanned.subprojects.iter().collect();
    let mut scope_code_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut scope_test_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut scope_inline_candidates: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for rel in &scanned.code_files {
        *scope_code_counts
            .entry(owning_scope(rel, &subprojects))
            .or_insert(0) += 1;
    }
    for rel in &scanned.test_files {
        *scope_test_counts
            .entry(owning_scope(rel, &subprojects))
            .or_insert(0) += 1;
    }
    for rel in &scanned.inline_test_candidates {
        scope_inline_candidates
            .entry(owning_scope(rel, &subprojects))
            .or_default()
            .push(rel.clone());
    }

    // Fallback for inline-test languages (e.g. Rust `#[test]` inside `src/`) when a scope has no
    // separate test files matching `is_test_file`.
    for (scope, candidates) in &scope_inline_candidates {
        if scope_test_counts.get(scope).copied().unwrap_or(0) > 0 {
            continue;
        }
        for rel in candidates {
            let path = root.join(rel);
            let Some(spec) = registry.for_path(&path) else {
                continue;
            };
            let Some(src) = read_bounded(&path) else {
                continue;
            };
            let stripped = parse::strip_comments(&src, spec.comment_style);
            if stripped.lines().any(|line| spec.is_test_annotation(line)) {
                *scope_test_counts.entry(scope.clone()).or_insert(0) += 1;
                break;
            }
        }
    }

    let total_code_scopes = scope_code_counts.len();
    let total_tests: usize = scope_test_counts.values().sum();
    let has_any_tests = total_tests > 0;
    let zero_tests_in_code_repo = total_code_scopes > 0 && !has_any_tests && !scanned.truncated;

    let missing_test_scopes: Vec<String> = scope_code_counts
        .keys()
        .filter(|scope| scope_test_counts.get(*scope).copied().unwrap_or(0) == 0)
        .map(|scope| {
            if scope.is_empty() {
                ".".to_string()
            } else {
                scope.clone()
            }
        })
        .collect();

    if total_code_scopes == 0 {
        checks.push(make_check(
            "test-harness",
            PillarStatus::NotApplicable,
            "No supported code files detected",
            None,
        ));
    } else if scanned.truncated && !has_any_tests {
        checks.push(make_check(
            "test-harness",
            PillarStatus::Warn,
            format!(
                "Non-git scan reached {MAX_NON_GIT_SCANNED_FILES}-file limit before finding tests"
            ),
            Some("Run inside a git repository for an unbounded scan.".to_string()),
        ));
    } else if zero_tests_in_code_repo {
        checks.push(make_check(
            "test-harness",
            PillarStatus::Fail,
            format!(
                "Zero test files found across {} detected code scope(s)",
                total_code_scopes
            ),
            Some(
                "Add at least a smoke test harness before running autonomous coding agents."
                    .to_string(),
            ),
        ));
        push_step(
            steps,
            RANK_ZERO_TESTS,
            "verification-loop",
            "Add at least a smoke test harness before enabling autonomous agents",
            "Add a unit/smoke test file for your stack and verify it passes locally",
        );
    } else if !missing_test_scopes.is_empty() {
        let joined = missing_test_scopes.join(", ");
        checks.push(make_check(
            "test-harness",
            PillarStatus::Warn,
            format!(
                "{} of {} code scope(s) missing tests: {joined}",
                missing_test_scopes.len(),
                total_code_scopes
            ),
            Some(format!("Add test files under: {joined}.")),
        ));
        push_step(
            steps,
            RANK_MISSING_SUBPROJECT_TESTS,
            "verification-loop",
            "Add tests to subprojects missing test coverage",
            format!("Add test files under: {joined}"),
        );
    } else {
        checks.push(make_check(
            "test-harness",
            PillarStatus::Pass,
            format!(
                "Tests detected across all {} code scope(s)",
                total_code_scopes
            ),
            None,
        ));
    }

    // 3b. .keenrule.toml or .keenrule-baseline.json presence (falls back to git root for subdir runs)
    let baseline_rel = cfg
        .policy
        .baseline_file
        .as_deref()
        .unwrap_or(".keenrule-baseline.json");
    let has_baseline = root.join(baseline_rel).is_file()
        || git_root.is_some_and(|gr| gr.join(baseline_rel).is_file());
    if has_keenrule_toml || has_baseline {
        let mut present = Vec::new();
        if has_keenrule_toml {
            present.push(".keenrule.toml");
        }
        if has_baseline {
            present.push(".keenrule-baseline.json");
        }
        checks.push(make_check(
            "keenrule-config",
            PillarStatus::Pass,
            format!("{} present", present.join(" and ")),
            None,
        ));
    } else {
        checks.push(make_check(
            "keenrule-config",
            PillarStatus::Warn,
            "Neither .keenrule.toml nor .keenrule-baseline.json found",
            Some("Run `keenrule init --detect` (and `keenrule baseline` for legacy repos).".to_string()),
        ));
        push_step(
            steps,
            RANK_KEENRULE_CONFIG,
            "verification-loop",
            "Initialize Keenrule config and baseline legacy findings",
            "keenrule init --detect && keenrule baseline",
        );
    }

    // 3c. Explicit KEEN023 diff_size guardrail check (Tier 3 prerequisite)
    if cfg.checks.diff_size {
        checks.push(make_check(
            "diff-size",
            PillarStatus::Pass,
            format!(
                "diff_size guardrail (KEEN023) enabled (max_diff_lines = {})",
                cfg.checks.max_diff_lines
            ),
            None,
        ));
    } else {
        let cmd = "Set `diff_size = true` under `[checks]` in .keenrule.toml";
        checks.push(make_check(
            "diff-size",
            PillarStatus::Warn,
            "diff_size guardrail (KEEN023) is disabled in .keenrule.toml (Tier 3 requirement)",
            Some(format!("{cmd}.")),
        ));
        push_step(
            steps,
            RANK_DIFF_SIZE,
            "verification-loop",
            "Enable small-batch diff-size guardrail (KEEN023) in .keenrule.toml",
            cmd,
        );
    }

    // 3d. TypeScript `tsconfig.json` `"strict": true` at root / detected subprojects
    let mut tsconfig_paths: BTreeSet<String> = BTreeSet::new();
    if root.join("tsconfig.json").is_file() {
        tsconfig_paths.insert("tsconfig.json".to_string());
    }
    for sub in &scanned.subprojects {
        let rel = format!("{sub}/tsconfig.json");
        if root.join(&rel).is_file() {
            tsconfig_paths.insert(rel);
        }
    }
    let non_strict_tsconfigs: Vec<String> = tsconfig_paths
        .iter()
        .filter(|rel| !tsconfig_enables_strict(&root.join(rel), 0))
        .cloned()
        .collect();
    if !tsconfig_paths.is_empty() {
        if non_strict_tsconfigs.is_empty() {
            checks.push(make_check(
                "tsconfig-strict",
                PillarStatus::Pass,
                format!(
                    r#""strict": true enabled in all {} tsconfig.json file(s)"#,
                    tsconfig_paths.len()
                ),
                None,
            ));
        } else {
            let joined = non_strict_tsconfigs.join(", ");
            let cmd = format!(r#"Set "strict": true in compilerOptions of {joined}"#);
            checks.push(make_check(
                "tsconfig-strict",
                PillarStatus::Warn,
                format!(r#"tsconfig.json missing "strict": true ({joined})"#),
                Some(format!("{cmd}.")),
            ));
            push_step(
                steps,
                RANK_TSCONFIG_STRICT,
                "verification-loop",
                "Enable TypeScript strict mode in tsconfig.json",
                cmd,
            );
        }
    }

    let status = aggregate_status(&checks);
    VerificationOutcome {
        pillar: PillarResult {
            id: "verification-loop".to_string(),
            name: "Verification Loop".to_string(),
            status,
            checks,
        },
        total_code_scopes,
        has_any_tests,
        zero_tests_in_code_repo,
    }
}

fn owning_scope(rel_path: &str, subprojects: &[&String]) -> String {
    let mut best = "";
    for sub in subprojects {
        let s = sub.as_str();
        if rel_path.starts_with(s)
            && rel_path.as_bytes().get(s.len()) == Some(&b'/')
            && s.len() > best.len()
        {
            best = s;
        }
    }
    best.to_string()
}

fn tsconfig_enables_strict(path: &Path, depth: u8) -> bool {
    if depth >= 8 {
        return false;
    }
    let Some(raw) = read_bounded(path) else {
        return false;
    };
    let Some(val) = agent_cfg::parse_jsonc(&raw) else {
        return false;
    };
    if let Some(strict) = val
        .get("compilerOptions")
        .and_then(|o| o.get("strict"))
        .and_then(Value::as_bool)
    {
        return strict;
    }

    // Solution-style tsconfig (`"files": []` with non-empty `"references"`): every reference must
    // resolve and enable strict mode (never pass on broken/missing references).
    let is_solution = val
        .get("files")
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty)
        && val
            .get("references")
            .and_then(Value::as_array)
            .is_some_and(|r| !r.is_empty());
    if is_solution {
        let Some(parent) = path.parent() else {
            return false;
        };
        let Some(refs) = val.get("references").and_then(Value::as_array) else {
            return false;
        };
        for entry in refs {
            let Some(ref_str) = entry.get("path").and_then(Value::as_str) else {
                return false;
            };
            let Some(target) = resolve_tsconfig_ref(parent, ref_str) else {
                return false;
            };
            if !tsconfig_enables_strict(&target, depth + 1) {
                return false;
            }
        }
        return true;
    }

    if let Some(extends) = val.get("extends").and_then(Value::as_str)
        && (extends.starts_with("./") || extends.starts_with("../"))
        && let Some(parent) = path.parent()
        && let Some(target) = resolve_tsconfig_ref(parent, extends)
    {
        return tsconfig_enables_strict(&target, depth + 1);
    }
    false
}

fn resolve_tsconfig_ref(base_dir: &Path, target: &str) -> Option<PathBuf> {
    let candidate = base_dir.join(target);
    if candidate.is_file() {
        return Some(candidate);
    }
    if candidate.is_dir() {
        let nested = candidate.join("tsconfig.json");
        if nested.is_file() {
            return Some(nested);
        }
    }
    let with_ext = base_dir.join(format!("{target}.json"));
    with_ext.is_file().then_some(with_ext)
}

// ---------------------------------------------------------------------------
// Pillar 4: CI Gate Integrity
// ---------------------------------------------------------------------------

struct CiGateOutcome {
    pillar: PillarResult,
    has_pr_ci: bool,
    ci_runs_tests: bool,
    ci_runs_keenrule: bool,
    keen008_errors: usize,
    has_codeowners: bool,
}

struct JobGate {
    name: String,
    prop_indent: Option<usize>,
    has_deploy: bool,
    has_gate: bool,
    pending_gate_indent: Option<usize>,
}

impl JobGate {
    fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            prop_indent: None,
            has_deploy: false,
            has_gate: false,
            pending_gate_indent: None,
        }
    }

    fn flush(self, rel: &str, found_deploy: &mut bool, ungated: &mut Vec<String>) {
        if self.has_deploy {
            *found_deploy = true;
            if !self.has_gate {
                ungated.push(format!("{rel} ({})", self.name));
            }
        }
    }

    fn check_property_gate(&mut self, indent: usize, trimmed: &str) {
        if let Some(block_indent) = self.pending_gate_indent {
            // Support both indented sequences/maps (`indent > block_indent`) and same-indent
            // YAML sequences (`needs:\n- test`, where `- ` starts at `indent == block_indent`).
            if indent > block_indent {
                let candidate = trimmed.strip_prefix('-').map(str::trim).unwrap_or(trimmed);
                if is_non_empty_gate_value(candidate) {
                    self.has_gate = true;
                    self.pending_gate_indent = None;
                } else if !trimmed.starts_with('-') {
                    self.pending_gate_indent = None;
                }
                return;
            }
            if indent == block_indent
                && let Some(item) = trimmed.strip_prefix('-')
            {
                if is_non_empty_gate_value(item.trim()) {
                    self.has_gate = true;
                    self.pending_gate_indent = None;
                }
                return;
            }
            self.pending_gate_indent = None;
        }

        let p_indent = *self.prop_indent.get_or_insert(indent);
        if indent != p_indent {
            return;
        }
        let rhs = trimmed
            .strip_prefix("environment:")
            .or_else(|| trimmed.strip_prefix("needs:"));
        if let Some(rhs) = rhs {
            let val = rhs.trim();
            if val.is_empty() {
                self.pending_gate_indent = Some(indent);
            } else if is_non_empty_gate_value(val) {
                self.has_gate = true;
            }
        }
    }
}

fn is_non_empty_gate_value(rhs: &str) -> bool {
    let compact: String = rhs.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    !matches!(
        compact.to_ascii_lowercase().as_str(),
        "" | "[]" | "{}" | "null" | "~" | "''" | "\"\""
    )
}

fn assess_ci_gate_integrity(
    root: &Path,
    git_root: Option<&Path>,
    no_code_repo: bool,
    scanned: &ScannedRepo,
    steps: &mut Vec<RankedStep>,
) -> CiGateOutcome {
    let mut checks = Vec::new();
    let re = regexes();

    let mut pr_workflows = Vec::new();
    let mut pr_keenrule_workflows = Vec::new();
    let mut any_keenrule_workflows = Vec::new();
    let mut pr_test_workflows = Vec::new();
    let mut any_test_workflows = Vec::new();
    let mut ungated_deploy_jobs = Vec::new();
    let mut has_deploy_jobs = false;

    for rel in &scanned.ci_workflow_files {
        let Some(content) = scanned.ci_yaml_contents.get(rel) else {
            continue;
        };
        let lower = rel.to_ascii_lowercase();
        let is_gha = ci_sec::is_github_actions_path(rel);
        let is_gitlab = ci_sec::is_gitlab_ci_path(rel);
        let is_root_gitlab = matches!(lower.as_str(), ".gitlab-ci.yml" | ".gitlab-ci.yaml");
        let is_circle = lower == ".circleci/config.yml" || lower.ends_with("/.circleci/config.yml");
        let is_copilot_setup = is_copilot_setup_workflow(&lower);

        let is_pr_workflow = if is_copilot_setup {
            false
        } else if is_gha {
            gha_has_pull_request_trigger(content)
        } else if is_gitlab {
            is_root_gitlab && has_active_yaml_content(content)
        } else if is_circle {
            has_active_yaml_content(content)
        } else {
            azure_has_pr_trigger(content)
        };

        let mut runs_keenrule = false;
        let mut runs_tests = false;
        if !is_copilot_setup {
            for line in content.lines() {
                let code = ci_sec::strip_yaml_comment(line).trim();
                if code.is_empty() || code.starts_with("name:") || code.starts_with("- name:") {
                    continue;
                }
                if re.keenrule_ci_cmd.is_match(code) {
                    runs_keenrule = true;
                }
                if code
                    .split("&&")
                    .flat_map(|s| s.split("||"))
                    .flat_map(|s| s.split(';'))
                    .map(str::trim)
                    .any(|seg| !re.ci_install_cmd.is_match(seg) && re.ci_test_cmd.is_match(seg))
                {
                    runs_tests = true;
                }
            }
        }

        if is_pr_workflow {
            pr_workflows.push(rel.clone());
            if runs_keenrule {
                pr_keenrule_workflows.push(rel.clone());
            }
            if runs_tests {
                pr_test_workflows.push(rel.clone());
            }
        }
        if runs_keenrule {
            any_keenrule_workflows.push(rel.clone());
        }
        if runs_tests {
            any_test_workflows.push(rel.clone());
        }

        if is_gha {
            let (found_deploy, ungated) = check_gha_deploy_gates(rel, content);
            if found_deploy {
                has_deploy_jobs = true;
            }
            ungated_deploy_jobs.extend(ungated);
        } else if is_gitlab {
            let (found_deploy, ungated) = check_gitlab_deploy_gates(rel, content);
            if found_deploy {
                has_deploy_jobs = true;
            }
            ungated_deploy_jobs.extend(ungated);
        }
    }

    let has_pr_ci = !pr_workflows.is_empty();
    if has_pr_ci {
        checks.push(make_check(
            "pr-ci-workflow",
            PillarStatus::Pass,
            format!("PR/MR CI workflow found ({})", pr_workflows.join(", ")),
            None,
        ));
    } else {
        checks.push(make_check(
            "pr-ci-workflow",
            PillarStatus::Warn,
            "No pull_request / MR CI workflow detected",
            Some(
                "Add a .github/workflows/ci.yml triggered on pull_request (or .gitlab-ci.yml)."
                    .to_string(),
            ),
        ));
    }

    let ci_runs_tests = !pr_test_workflows.is_empty();
    if ci_runs_tests {
        checks.push(make_check(
            "ci-runs-tests",
            PillarStatus::Pass,
            format!("PR CI runs automated tests ({})", pr_test_workflows.join(", ")),
            None,
        ));
    } else if !any_test_workflows.is_empty() {
        checks.push(make_check(
            "ci-runs-tests",
            PillarStatus::Warn,
            format!(
                "Automated tests run in CI ({}) but not on a pull_request/MR workflow",
                any_test_workflows.join(", ")
            ),
            Some("Run your automated test suite on `pull_request` workflows.".to_string()),
        ));
    } else {
        checks.push(make_check(
            "ci-runs-tests",
            PillarStatus::Warn,
            "No PR/MR CI workflow runs an automated test command",
            Some(
                "Add a test step (e.g. pytest, npm test, cargo test, go test) to your PR CI workflow."
                    .to_string(),
            ),
        ));
    }

    let ci_runs_keenrule = !pr_keenrule_workflows.is_empty();
    if ci_runs_keenrule {
        checks.push(make_check(
            "ci-runs-keenrule",
            PillarStatus::Pass,
            format!("PR CI runs Keenrule guardrails ({})", pr_keenrule_workflows.join(", ")),
            None,
        ));
    } else if !any_keenrule_workflows.is_empty() {
        checks.push(make_check(
            "ci-runs-keenrule",
            PillarStatus::Warn,
            format!(
                "Keenrule runs in CI ({}) but not on a pull_request/MR workflow",
                any_keenrule_workflows.join(", ")
            ),
            Some(
                "Trigger your Keenrule CI workflow on `pull_request` so PRs are gated before merge."
                    .to_string(),
            ),
        ));
    } else {
        checks.push(make_check(
            "ci-runs-keenrule",
            PillarStatus::Warn,
            "No CI workflow invokes `keenrule check` or `michaelbrewer/keenrule`",
            Some(
                "Add `uses: michaelbrewer/keenrule@<sha>` or `keenrule check --base origin/${{ github.base_ref }}` to PR CI."
                    .to_string(),
            ),
        ));
    }

    let ci_tests_ok = ci_runs_tests || no_code_repo;
    if !has_pr_ci || !ci_runs_keenrule || !ci_tests_ok {
        let (title, cmd) = if has_pr_ci && ci_runs_keenrule && !ci_tests_ok {
            (
                "Run automated tests in your pull_request CI workflow",
                "Add your stack's test command (e.g. pytest, npm test, cargo test, go test) to your pull_request workflow",
            )
        } else {
            (
                "Add a pull_request CI workflow running tests and keenrule check",
                "Add .github/workflows/ci.yml on pull_request running tests and `keenrule check --base origin/${{ github.base_ref }}`",
            )
        };
        push_step(steps, RANK_PR_CI, "ci-gate-integrity", title, cmd);
    }

    // 4c. Scan discovered CI workflows, Dockerfiles, and K8s manifests (skip arbitrary YAML).
    let mut keen008_errors = 0usize;
    let mut has_unpinned_actions = false;
    let mut sample_errors = Vec::new();
    let mut scanned_ci_count = 0usize;

    for rel in &scanned.ci_or_container_files {
        let Some(content) = scanned.ci_yaml_contents.get(rel) else {
            continue;
        };
        let is_actual_ci_or_container = ci_sec::is_ci_workflow_path(rel)
            || ci_sec::is_dockerfile_path(rel)
            || ci_sec::has_k8s_markers(content);
        if !is_actual_ci_or_container {
            continue;
        }
        scanned_ci_count += 1;
        for f in ci_sec::scan_ci_and_containers(rel, content) {
            if f.code == "KEEN008" && f.severity == Severity::Error {
                keen008_errors += 1;
                if f.message.contains("Unpinned third-party action") {
                    has_unpinned_actions = true;
                }
                if sample_errors.len() < 3 {
                    let loc = match f.line {
                        Some(l) => format!("{}:{l}", f.file),
                        None => f.file.clone(),
                    };
                    let sym = f
                        .symbol
                        .as_deref()
                        .map(|s| format!(" [{s}]"))
                        .unwrap_or_default();
                    sample_errors.push(format!("{loc}{sym}"));
                }
            }
        }
    }

    if scanned_ci_count == 0 {
        checks.push(make_check(
            "ci-security",
            PillarStatus::NotApplicable,
            "No CI, Dockerfile, or Kubernetes manifests to scan for KEEN008",
            None,
        ));
    } else if keen008_errors > 0 {
        let (title, cmd) = if has_unpinned_actions {
            (
                "Pin GitHub Actions to 40-char SHAs and fix KEEN008 errors",
                "keenrule fix --pin-actions && keenrule check --all --only ci-supply-chain",
            )
        } else {
            (
                "Fix KEEN008 security errors in CI/container configs",
                "keenrule check --all --only ci-supply-chain",
            )
        };
        checks.push(make_check(
            "ci-security",
            PillarStatus::Fail,
            format!(
                "{keen008_errors} KEEN008 error(s) in CI/container configs (e.g. {})",
                sample_errors.join(", ")
            ),
            Some(format!("Run `{cmd}` to resolve KEEN008 findings.")),
        ));
        push_step(steps, RANK_KEEN008, "ci-gate-integrity", title, cmd);
    } else {
        checks.push(make_check(
            "ci-security",
            PillarStatus::Pass,
            format!("Zero KEEN008 errors across {scanned_ci_count} CI/container file(s)"),
            None,
        ));
    }

    // 4d. Advisory deploy job gate check (`environment:` or `needs:`)
    if has_deploy_jobs {
        if ungated_deploy_jobs.is_empty() {
            checks.push(make_check(
                "ci-deploy-gate",
                PillarStatus::Pass,
                "CI deploy job(s) declare `environment:` or `needs:`",
                None,
            ));
        } else {
            let rem = format!(
                "Add `environment:` and/or `needs:` on CI deploy job(s): {}",
                ungated_deploy_jobs.join(", ")
            );
            checks.push(make_check(
                "ci-deploy-gate",
                PillarStatus::Warn,
                format!(
                    "CI deploy job(s) missing `environment:` or `needs:`: {}",
                    ungated_deploy_jobs.join(", ")
                ),
                Some(rem.clone()),
            ));
            push_step(
                steps,
                RANK_DEPLOY_GATE,
                "ci-gate-integrity",
                "Gate CI deploy jobs behind environment: or needs:",
                rem,
            );
        }
    }

    // 4e. Explicit CODEOWNERS check (Tier 3 prerequisite)
    let found_codeowners = CODEOWNERS_PATHS.iter().copied().find(|p| {
        root.join(p).is_file() || git_root.is_some_and(|gr| gr.join(p).is_file())
    });
    let has_codeowners = found_codeowners.is_some();
    if let Some(path) = found_codeowners {
        checks.push(make_check(
            "codeowners",
            PillarStatus::Pass,
            format!("CODEOWNERS present ({path})"),
            None,
        ));
    } else {
        let cmd = "Create .github/CODEOWNERS mapping sensitive paths to owning teams";
        checks.push(make_check(
            "codeowners",
            PillarStatus::Warn,
            "No CODEOWNERS file found (Tier 3 requirement)",
            Some(format!("{cmd}.")),
        ));
        push_step(
            steps,
            RANK_CODEOWNERS,
            "ci-gate-integrity",
            "Add CODEOWNERS for domain-owner PR review",
            cmd,
        );
    }

    let status = aggregate_status(&checks);
    CiGateOutcome {
        pillar: PillarResult {
            id: "ci-gate-integrity".to_string(),
            name: "CI Gate Integrity".to_string(),
            status,
            checks,
        },
        has_pr_ci,
        ci_runs_tests,
        ci_runs_keenrule,
        keen008_errors,
        has_codeowners,
    }
}

fn is_copilot_setup_workflow(lower_rel: &str) -> bool {
    let base = lower_rel.rsplit('/').next().unwrap_or(lower_rel);
    matches!(base, "copilot-setup-steps.yml" | "copilot-setup-steps.yaml")
}

fn has_active_yaml_content(content: &str) -> bool {
    content
        .lines()
        .any(|line| !ci_sec::strip_yaml_comment(line).trim().is_empty())
}

fn azure_has_pr_trigger(content: &str) -> bool {
    if !has_active_yaml_content(content) {
        return false;
    }
    for raw in content.lines() {
        let code = ci_sec::strip_yaml_comment(raw);
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }
        if ci_sec::leading_spaces(raw) == 0
            && let Some(rhs) = trimmed.strip_prefix("pr:")
            && rhs
                .trim()
                .trim_matches(['"', '\''])
                .eq_ignore_ascii_case("none")
        {
            return false;
        }
    }
    true
}

fn gha_has_pull_request_trigger(content: &str) -> bool {
    let re = &regexes().pr_trigger;
    let mut in_on_block = false;
    for raw in content.lines() {
        let code = ci_sec::strip_yaml_comment(raw);
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = ci_sec::leading_spaces(raw);
        if in_on_block && indent == 0 && !trimmed.starts_with('-') {
            in_on_block = false;
        }
        if indent == 0 {
            let on_rhs = trimmed
                .strip_prefix("on:")
                .or_else(|| trimmed.strip_prefix("'on':"))
                .or_else(|| trimmed.strip_prefix("\"on\":"));
            if let Some(rhs) = on_rhs {
                let rhs = rhs.trim();
                if rhs.is_empty() {
                    in_on_block = true;
                } else if re.is_match(rhs) {
                    return true;
                }
                continue;
            }
        }
        if in_on_block && re.is_match(trimmed) {
            return true;
        }
    }
    false
}

fn check_gha_deploy_gates(rel: &str, content: &str) -> (bool, Vec<String>) {
    let deploy_re = &regexes().deploy_cmd;
    let mut in_jobs = false;
    let mut job_indent: Option<usize> = None;
    let mut current_job: Option<JobGate> = None;
    let mut run_block_indent: Option<usize> = None;
    let mut found_deploy = false;
    let mut ungated = Vec::new();

    for raw in content.lines() {
        let indent = ci_sec::leading_spaces(raw);
        let trimmed_raw = raw.trim();
        if trimmed_raw.is_empty() {
            continue;
        }

        if let Some(block_indent) = run_block_indent {
            if indent > block_indent {
                if !trimmed_raw.starts_with('#')
                    && deploy_re.is_match(trimmed_raw)
                    && let Some(job) = current_job.as_mut()
                {
                    job.has_deploy = true;
                }
                continue;
            }
            run_block_indent = None;
        }

        let code = ci_sec::strip_yaml_comment(raw);
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }

        if indent == 0 {
            if trimmed == "jobs:" {
                in_jobs = true;
                job_indent = None;
            } else {
                if let Some(job) = current_job.take() {
                    job.flush(rel, &mut found_deploy, &mut ungated);
                }
                in_jobs = false;
            }
            continue;
        }
        if !in_jobs {
            continue;
        }

        let j_indent = *job_indent.get_or_insert(indent);
        if indent == j_indent
            && !trimmed.starts_with('-')
            && let Some(job_name) = trimmed.strip_suffix(':')
        {
            if let Some(job) = current_job.take() {
                job.flush(rel, &mut found_deploy, &mut ungated);
            }
            current_job = Some(JobGate::new(job_name.trim()));
            continue;
        }

        if let Some(job) = current_job.as_mut() {
            job.check_property_gate(indent, trimmed);
            let run_rhs = trimmed
                .strip_prefix("- run:")
                .or_else(|| trimmed.strip_prefix("run:"));
            if let Some(rhs) = run_rhs {
                let rhs = rhs.trim();
                if rhs.is_empty() || rhs.starts_with('|') || rhs.starts_with('>') {
                    run_block_indent = Some(indent);
                } else if deploy_re.is_match(rhs) {
                    job.has_deploy = true;
                }
            } else if !trimmed.starts_with("name:")
                && !trimmed.starts_with("- name:")
                && deploy_re.is_match(trimmed)
            {
                job.has_deploy = true;
            }
        }
    }

    if let Some(job) = current_job {
        job.flush(rel, &mut found_deploy, &mut ungated);
    }
    (found_deploy, ungated)
}

fn check_gitlab_deploy_gates(rel: &str, content: &str) -> (bool, Vec<String>) {
    const RESERVED: &[&str] = &[
        "stages",
        "variables",
        "default",
        "include",
        "workflow",
        "image",
        "services",
        "cache",
        "before_script",
        "after_script",
        "spec",
    ];
    let deploy_re = &regexes().deploy_cmd;
    let mut current_job: Option<JobGate> = None;
    let mut found_deploy = false;
    let mut ungated = Vec::new();

    for raw in content.lines() {
        let code = ci_sec::strip_yaml_comment(raw);
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = ci_sec::leading_spaces(raw);
        if indent == 0 {
            if let Some(job) = current_job.take() {
                job.flush(rel, &mut found_deploy, &mut ungated);
            }
            if let Some(key) = trimmed.strip_suffix(':') {
                let name = key.trim();
                if !name.starts_with('.') && !RESERVED.contains(&name) {
                    current_job = Some(JobGate::new(name));
                }
            }
            continue;
        }
        if let Some(job) = current_job.as_mut() {
            job.check_property_gate(indent, trimmed);
            if deploy_re.is_match(trimmed) {
                job.has_deploy = true;
            }
        }
    }
    if let Some(job) = current_job {
        job.flush(rel, &mut found_deploy, &mut ungated);
    }
    (found_deploy, ungated)
}

// ---------------------------------------------------------------------------
// Pillar 5: Reproducibility
// ---------------------------------------------------------------------------

struct ReproOutcome {
    pillar: PillarResult,
    lockfiles_ok: bool,
}

fn assess_reproducibility(
    root: &Path,
    git_root: Option<&Path>,
    scanned: &ScannedRepo,
    steps: &mut Vec<RankedStep>,
) -> ReproOutcome {
    let mut checks = Vec::new();
    let stop_root = git_root.unwrap_or(root);

    // 5a. package.json (only when dependencies/devDependencies/optionalDependencies/peerDependencies exist)
    for dir_rel in &scanned.package_json_dirs {
        let dir = resolve_dir(root, dir_rel);
        let Some(raw) = read_bounded(&dir.join("package.json")) else {
            continue;
        };
        if !package_json_has_dependencies(&raw) {
            continue;
        }
        let label = manifest_label(dir_rel, "package.json");
        let found = find_js_lockfile(&dir, stop_root);
        push_lockfile_check(
            &mut checks,
            steps,
            &label,
            found,
            &format!("Missing lockfile for {label}"),
            format!("Generate and commit a lockfile (package-lock.json, pnpm-lock.yaml, yarn.lock, or bun.lock) for {label}."),
            scoped_cmd(dir_rel, "npm install --package-lock-only"),
        );
    }

    // 5b. pyproject.toml (only when dependencies or dependency-groups are declared)
    for dir_rel in &scanned.pyproject_dirs {
        let dir = resolve_dir(root, dir_rel);
        let Some(raw) = read_bounded(&dir.join("pyproject.toml")) else {
            continue;
        };
        if !pyproject_has_dependencies(&raw) {
            continue;
        }
        let label = manifest_label(dir_rel, "pyproject.toml");
        let found = find_python_lockfile_up_to(&dir, stop_root);
        push_lockfile_check(
            &mut checks,
            steps,
            &label,
            found,
            &format!("Missing Python lockfile for {label}"),
            format!("Generate and commit a lockfile (uv.lock, poetry.lock, pdm.lock, Pipfile.lock, or requirements*.lock) for {label}."),
            scoped_cmd(dir_rel, "uv lock"),
        );
    }

    // 5c. Root Terraform configurations -> .terraform.lock.hcl (skip reusable child modules)
    for dir_rel in &scanned.root_tf_dirs {
        let dir = resolve_dir(root, dir_rel);
        let label = if dir_rel.is_empty() {
            "*.tf".to_string()
        } else {
            format!("{dir_rel}/*.tf")
        };
        let found = find_file_in_ancestors(&dir, stop_root, ".terraform.lock.hcl")
            .then(|| ".terraform.lock.hcl".to_string());
        push_lockfile_check(
            &mut checks,
            steps,
            &label,
            found,
            &format!("Missing .terraform.lock.hcl for {label}"),
            format!("Run `terraform init` and commit `.terraform.lock.hcl` for {label}."),
            scoped_cmd(dir_rel, "terraform init"),
        );
    }

    // 5d. go.mod (when `require` is present) -> go.sum
    for dir_rel in &scanned.go_mod_dirs {
        let dir = resolve_dir(root, dir_rel);
        let Some(raw) = read_bounded(&dir.join("go.mod")) else {
            continue;
        };
        if !go_mod_has_require(&raw) {
            continue;
        }
        let label = manifest_label(dir_rel, "go.mod");
        let found = dir.join("go.sum").is_file().then(|| "go.sum".to_string());
        push_lockfile_check(
            &mut checks,
            steps,
            &label,
            found,
            &format!("Missing go.sum for {label}"),
            format!("Run `go mod tidy` and commit `go.sum` for {label}."),
            scoped_cmd(dir_rel, "go mod tidy"),
        );
    }

    // 5e. Cargo.toml (with [[bin]] or src/main.rs) -> Cargo.lock
    for dir_rel in &scanned.cargo_toml_dirs {
        let dir = resolve_dir(root, dir_rel);
        let Some(raw) = read_bounded(&dir.join("Cargo.toml")) else {
            continue;
        };
        if !cargo_is_binary_crate(&dir, &raw) {
            continue;
        }
        let label = manifest_label(dir_rel, "Cargo.toml");
        let found = find_cargo_lockfile(&dir, stop_root);
        push_lockfile_check(
            &mut checks,
            steps,
            &label,
            found,
            &format!("Missing Cargo.lock for binary crate {label}"),
            format!("Run `cargo generate-lockfile` and commit `Cargo.lock` for {label}."),
            scoped_cmd(dir_rel, "cargo generate-lockfile"),
        );
    }

    if checks.is_empty() {
        checks.push(make_check(
            "lockfiles",
            PillarStatus::NotApplicable,
            "No manifest ecosystems requiring lockfiles detected",
            None,
        ));
    }

    let status = aggregate_status(&checks);
    let lockfiles_ok = matches!(status, PillarStatus::Pass | PillarStatus::NotApplicable);
    ReproOutcome {
        pillar: PillarResult {
            id: "reproducibility".to_string(),
            name: "Reproducibility".to_string(),
            status,
            checks,
        },
        lockfiles_ok,
    }
}

fn push_lockfile_check(
    checks: &mut Vec<ReadinessCheck>,
    steps: &mut Vec<RankedStep>,
    label: &str,
    found: Option<String>,
    missing_summary: &str,
    remediation: String,
    cmd: String,
) {
    if let Some(lock) = found {
        checks.push(make_check(
            format!("lockfile:{label}"),
            PillarStatus::Pass,
            format!("Lockfile present for {label} ({lock})"),
            None,
        ));
    } else {
        checks.push(make_check(
            format!("lockfile:{label}"),
            PillarStatus::Warn,
            missing_summary,
            Some(remediation),
        ));
        push_step(
            steps,
            RANK_LOCKFILE,
            "reproducibility",
            "Commit missing lockfile(s) for reproducible builds",
            cmd,
        );
    }
}

fn resolve_dir(root: &Path, dir_rel: &str) -> PathBuf {
    if dir_rel.is_empty() {
        root.to_path_buf()
    } else {
        root.join(dir_rel)
    }
}

fn manifest_label(dir_rel: &str, name: &str) -> String {
    if dir_rel.is_empty() {
        name.to_string()
    } else {
        format!("{dir_rel}/{name}")
    }
}

fn scoped_cmd(dir_rel: &str, cmd: &str) -> String {
    if dir_rel.is_empty() {
        cmd.to_string()
    } else {
        format!("cd {dir_rel} && {cmd}")
    }
}

fn package_json_has_dependencies(raw: &str) -> bool {
    let Some(val) = agent_cfg::parse_jsonc(raw) else {
        return false;
    };
    [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ]
    .iter()
    .any(|key| val.get(*key).and_then(Value::as_object).is_some_and(|m| !m.is_empty()))
}

fn find_in_ancestors<T>(
    start_dir: &Path,
    stop_root: &Path,
    mut check: impl FnMut(&Path, bool) -> Option<T>,
) -> Option<T> {
    let mut cur = Some(start_dir);
    let mut is_start = true;
    while let Some(dir) = cur {
        if !is_start && !dir.starts_with(stop_root) {
            break;
        }
        if let Some(found) = check(dir, is_start) {
            return Some(found);
        }
        if dir == stop_root {
            break;
        }
        is_start = false;
        cur = dir.parent();
    }
    None
}

fn find_js_lockfile(start_dir: &Path, stop_root: &Path) -> Option<String> {
    find_in_ancestors(start_dir, stop_root, |dir, is_start| {
        let eligible = is_start
            || dir.join("pnpm-workspace.yaml").is_file()
            || read_bounded(&dir.join("package.json"))
                .and_then(|s| agent_cfg::parse_jsonc(&s))
                .is_some_and(|v| package_json_has_workspaces(&v));
        eligible
            .then(|| JS_LOCKFILES.iter().find(|l| dir.join(l).is_file()))
            .flatten()
            .map(|l| (*l).to_string())
    })
}

fn package_json_has_workspaces(val: &Value) -> bool {
    match val.get("workspaces") {
        Some(Value::Array(arr)) => !arr.is_empty(),
        Some(Value::Object(map)) => map
            .get("packages")
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.is_empty()),
        _ => false,
    }
}

fn find_cargo_lockfile(start_dir: &Path, stop_root: &Path) -> Option<String> {
    find_in_ancestors(start_dir, stop_root, |dir, is_start| {
        let eligible = is_start
            || read_bounded(&dir.join("Cargo.toml")).is_some_and(|s| s.contains("[workspace]"));
        (eligible && dir.join("Cargo.lock").is_file()).then(|| "Cargo.lock".to_string())
    })
}

fn find_python_lockfile_up_to(start_dir: &Path, stop_root: &Path) -> Option<String> {
    find_in_ancestors(start_dir, stop_root, |dir, _| find_python_lockfile_in_dir(dir))
}

fn find_python_lockfile_in_dir(dir: &Path) -> Option<String> {
    for lock in PY_LOCKFILES {
        if dir.join(lock).is_file() {
            return Some((*lock).to_string());
        }
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Ok(ft) = entry.file_type()
                && ft.is_file()
                && let Some(name) = entry.file_name().to_str()
                && name.starts_with("requirements")
                && name.ends_with(".lock")
            {
                return Some(name.to_string());
            }
        }
    }
    None
}

fn find_file_in_ancestors(start_dir: &Path, stop_root: &Path, file_name: &str) -> bool {
    find_in_ancestors(start_dir, stop_root, |dir, _| {
        dir.join(file_name).is_file().then_some(())
    })
    .is_some()
}

fn pyproject_has_dependencies(raw: &str) -> bool {
    let Ok(val) = toml::from_str::<toml::Value>(raw) else {
        return false;
    };
    let project_deps = val
        .get("project")
        .and_then(|p| p.get("dependencies"))
        .and_then(toml::Value::as_array)
        .is_some_and(|a| !a.is_empty());
    let project_opt_deps = val
        .get("project")
        .and_then(|p| p.get("optional-dependencies"))
        .and_then(toml::Value::as_table)
        .is_some_and(|t| {
            t.values()
                .any(|v| v.as_array().is_some_and(|a| !a.is_empty()))
        });
    let pep735_groups = val
        .get("dependency-groups")
        .and_then(toml::Value::as_table)
        .is_some_and(|t| {
            t.values()
                .any(|v| v.as_array().is_some_and(|a| !a.is_empty()))
        });
    let poetry = val.get("tool").and_then(|t| t.get("poetry"));
    let poetry_deps = poetry
        .and_then(|p| p.get("dependencies"))
        .and_then(toml::Value::as_table)
        .is_some_and(|t| t.keys().any(|k| !k.eq_ignore_ascii_case("python")));
    let poetry_dev_deps = poetry
        .and_then(|p| p.get("dev-dependencies"))
        .and_then(toml::Value::as_table)
        .is_some_and(|t| !t.is_empty());
    let poetry_groups = poetry
        .and_then(|p| p.get("group"))
        .and_then(toml::Value::as_table)
        .is_some_and(|groups| {
            groups.values().any(|g| {
                g.get("dependencies")
                    .and_then(toml::Value::as_table)
                    .is_some_and(|t| !t.is_empty())
            })
        });
    project_deps
        || project_opt_deps
        || pep735_groups
        || poetry_deps
        || poetry_dev_deps
        || poetry_groups
}

fn go_mod_has_require(raw: &str) -> bool {
    raw.lines().any(|line| {
        let code = line.split("//").next().unwrap_or(line).trim();
        code == "require" || code.starts_with("require ") || code.starts_with("require(")
    })
}

fn cargo_is_binary_crate(dir: &Path, raw: &str) -> bool {
    if dir.join("src/main.rs").is_file() {
        return true;
    }
    toml::from_str::<toml::Value>(raw)
        .ok()
        .and_then(|v| v.get("bin")?.as_array().map(|a| !a.is_empty()))
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Pillar 6: Stack-Conditional Operational Signals (advisory only, NEVER Fail)
// ---------------------------------------------------------------------------

fn assess_operational_signals(scanned: &ScannedRepo, steps: &mut Vec<RankedStep>) -> PillarResult {
    let mut checks = Vec::new();

    // 6a. Terraform remote backend + locking (only when root Terraform configurations exist)
    if !scanned.root_tf_dirs.is_empty() {
        match inspect_terraform_backend(&scanned.root_tf_dirs, &scanned.tf_by_dir) {
            TfBackendState::RemoteLocked(kind) => {
                checks.push(make_check(
                    "terraform-remote-backend",
                    PillarStatus::Pass,
                    format!("Terraform remote backend ({kind}) with state locking configured"),
                    None,
                ));
            }
            TfBackendState::S3WithoutLock => {
                let rem = "Add `use_lockfile = true` (Terraform >=1.10) or `dynamodb_table` to your Terraform `backend \"s3\"` block.";
                checks.push(make_check(
                    "terraform-remote-backend",
                    PillarStatus::Warn,
                    "Terraform `backend \"s3\"` configured without state locking (`use_lockfile = true` or `dynamodb_table`)",
                    Some(rem.to_string()),
                ));
                push_step(
                    steps,
                    RANK_OPS_SIGNAL,
                    "operational-signals",
                    "Enable Terraform S3 state locking",
                    rem,
                );
            }
            TfBackendState::LocalOrMissing => {
                let rem = "Configure a remote Terraform backend (e.g. s3 with `use_lockfile = true`, gcs, azurerm, or `cloud {}`) instead of local state.";
                checks.push(make_check(
                    "terraform-remote-backend",
                    PillarStatus::Warn,
                    "Root Terraform config detected without a remote `backend` block and state locking",
                    Some(rem.to_string()),
                ));
                push_step(
                    steps,
                    RANK_OPS_SIGNAL,
                    "operational-signals",
                    "Configure remote Terraform backend with state locking",
                    rem,
                );
            }
        }
    }

    // 6b. SQL migrations directory presence (advisory Warn when SQL exists without migrations)
    if !scanned.sql_migration_dirs.is_empty() {
        let dirs: Vec<String> = scanned
            .sql_migration_dirs
            .iter()
            .take(3)
            .map(|d| if d.is_empty() { ".".to_string() } else { d.clone() })
            .collect();
        checks.push(make_check(
            "sql-migrations",
            PillarStatus::Pass,
            format!("SQL migration directory detected ({})", dirs.join(", ")),
            None,
        ));
    } else if scanned.has_sql_files {
        let rem = "Organize SQL schema changes in a versioned migrations directory (e.g. migrations/, supabase/migrations/, prisma/migrations/, alembic/, or flyway/).";
        checks.push(make_check(
            "sql-migrations",
            PillarStatus::Warn,
            "SQL files detected without a versioned migrations directory",
            Some(rem.to_string()),
        ));
        push_step(
            steps,
            RANK_OPS_SIGNAL,
            "operational-signals",
            "Organize SQL schema changes into versioned migrations",
            rem,
        );
    }

    // 6c. Kubernetes Deployment / StatefulSet / Rollout probes & PodDisruptionBudget
    let k8s = inspect_k8s_workloads(&scanned.yaml_files, &scanned.ci_yaml_contents);
    if k8s.workload_count > 0 {
        if k8s.missing_probes.is_empty() && k8s.has_pdb {
            checks.push(make_check(
                "k8s-workload-resilience",
                PillarStatus::Pass,
                format!(
                    "{} Kubernetes workload(s) define readinessProbe, livenessProbe, and PodDisruptionBudget (static config only)",
                    k8s.workload_count
                ),
                None,
            ));
        } else {
            let mut gaps = Vec::new();
            if !k8s.missing_probes.is_empty() {
                gaps.push(format!(
                    "missing readinessProbe/livenessProbe in {}",
                    k8s.missing_probes.join(", ")
                ));
            }
            if !k8s.has_pdb {
                gaps.push("no PodDisruptionBudget found".to_string());
            }
            let rem = "Add readinessProbe, livenessProbe, and a PodDisruptionBudget for Kubernetes workloads.";
            checks.push(make_check(
                "k8s-workload-resilience",
                PillarStatus::Warn,
                format!(
                    "Kubernetes workload advisory ({} workload(s)): {}",
                    k8s.workload_count,
                    gaps.join("; ")
                ),
                Some(rem.to_string()),
            ));
            push_step(
                steps,
                RANK_OPS_SIGNAL,
                "operational-signals",
                "Add Kubernetes workload probes and PodDisruptionBudget",
                rem,
            );
        }
    }

    if checks.is_empty() {
        checks.push(make_check(
            "stack-signals",
            PillarStatus::NotApplicable,
            "No Terraform, SQL migrations, or Kubernetes workloads detected",
            None,
        ));
    }

    let status = aggregate_status(&checks);
    debug_assert_ne!(status, PillarStatus::Fail);

    PillarResult {
        id: "operational-signals".to_string(),
        name: "Operational Signals".to_string(),
        status,
        checks,
    }
}

enum TfBackendState {
    RemoteLocked(String),
    S3WithoutLock,
    LocalOrMissing,
}

fn inspect_terraform_backend(
    root_tf_dirs: &BTreeSet<String>,
    tf_by_dir: &BTreeMap<String, Vec<String>>,
) -> TfBackendState {
    let mut locked_kind: Option<String> = None;
    let mut any_s3_unlocked = false;

    // Evaluate every root Terraform directory independently and report the worst state across all
    // root directories so an unlocked env is never hidden by a locked one.
    for dir_rel in root_tf_dirs {
        let Some(contents) = tf_by_dir.get(dir_rel) else {
            return TfBackendState::LocalOrMissing;
        };
        match inspect_single_terraform_dir(contents) {
            TfBackendState::LocalOrMissing => return TfBackendState::LocalOrMissing,
            TfBackendState::S3WithoutLock => any_s3_unlocked = true,
            TfBackendState::RemoteLocked(kind) => locked_kind = Some(kind),
        }
    }

    if any_s3_unlocked {
        TfBackendState::S3WithoutLock
    } else if let Some(kind) = locked_kind {
        TfBackendState::RemoteLocked(kind)
    } else {
        TfBackendState::LocalOrMissing
    }
}

fn inspect_single_terraform_dir(contents: &[String]) -> TfBackendState {
    let re = regexes();
    let mut saw_s3_unlocked = false;
    for clean in contents {
        if re.tf_cloud_block.is_match(clean) {
            return TfBackendState::RemoteLocked("cloud".to_string());
        }
        for caps in re.tf_backend_block.captures_iter(clean) {
            let kind = caps[1].trim().to_ascii_lowercase();
            if kind == "local" {
                continue;
            }
            if kind == "s3" {
                let start = caps.get(0).map(|m| m.start()).unwrap_or(0);
                let block = extract_brace_block(&clean[start..]);
                if re.tf_s3_lockfile.is_match(block) || re.tf_s3_dynamodb.is_match(block) {
                    return TfBackendState::RemoteLocked("s3".to_string());
                }
                saw_s3_unlocked = true;
            } else {
                return TfBackendState::RemoteLocked(kind);
            }
        }
    }
    if saw_s3_unlocked {
        TfBackendState::S3WithoutLock
    } else {
        TfBackendState::LocalOrMissing
    }
}

fn extract_brace_block(src: &str) -> &str {
    let bytes = src.as_bytes();
    let mut depth = 0usize;
    let mut started = false;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'{' {
            depth += 1;
            started = true;
        } else if b == b'}' && started {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return &src[..=i];
            }
        }
    }
    src
}

struct K8sInspection {
    workload_count: usize,
    missing_probes: Vec<String>,
    has_pdb: bool,
}

fn inspect_k8s_workloads(
    yaml_files: &BTreeSet<String>,
    contents: &BTreeMap<String, String>,
) -> K8sInspection {
    let mut workload_count = 0usize;
    let mut missing_probes: BTreeSet<String> = BTreeSet::new();
    let mut has_pdb = false;

    for rel in yaml_files {
        let Some(raw) = contents.get(rel) else {
            continue;
        };
        for doc in raw.split("\n---") {
            let mut has_api_version = false;
            let mut kind: Option<String> = None;
            let mut has_readiness = false;
            let mut has_liveness = false;

            for line in doc.lines() {
                let code = ci_sec::strip_yaml_comment(line);
                let trimmed = code.trim();
                if trimmed.is_empty() || trimmed == "---" {
                    continue;
                }
                if code.starts_with("apiVersion:") {
                    has_api_version = true;
                } else if let Some(rest) = code.strip_prefix("kind:") {
                    kind = Some(rest.trim().trim_matches(['"', '\'']).to_string());
                }
                if trimmed.starts_with("readinessProbe:") {
                    has_readiness = true;
                }
                if trimmed.starts_with("livenessProbe:") {
                    has_liveness = true;
                }
            }

            if !has_api_version {
                continue;
            }
            match kind.as_deref() {
                Some("PodDisruptionBudget") => has_pdb = true,
                Some("Deployment" | "StatefulSet" | "Rollout") => {
                    workload_count += 1;
                    if !has_readiness || !has_liveness {
                        missing_probes.insert(rel.clone());
                    }
                }
                _ => {}
            }
        }
    }

    K8sInspection {
        workload_count,
        missing_probes: missing_probes.into_iter().collect(),
        has_pdb,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    struct TempRepo(PathBuf);

    impl TempRepo {
        fn new(label: &str) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "keenrule-readiness-test-{label}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }

        fn write(&self, rel: &str, content: &str) {
            let p = self.0.join(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(p, content).unwrap();
        }

        fn init_git(&self) {
            let status = Command::new("git")
                .current_dir(&self.0)
                .args(["init", "-q"])
                .status()
                .expect("git must be installed");
            assert!(status.success());
            let _ = Command::new("git")
                .current_dir(&self.0)
                .args(["config", "user.email", "test@keenrule.dev"])
                .status();
            let _ = Command::new("git")
                .current_dir(&self.0)
                .args(["config", "user.name", "Keenrule Test"])
                .status();
        }

        fn git_add(&self, args: &[&str]) {
            let status = Command::new("git")
                .current_dir(&self.0)
                .arg("add")
                .args(args)
                .status()
                .expect("git add must succeed");
            assert!(status.success());
        }
    }

    impl Drop for TempRepo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn assess(repo: &TempRepo) -> ReadinessReport {
        assess_path(repo.path())
    }

    fn assess_path(path: &Path) -> ReadinessReport {
        let cfg_path = path.join(".keenrule.toml");
        let cfg = Config::load(&cfg_path).unwrap();
        let registry = LanguageRegistry::build(&cfg).unwrap();
        assess_repo(
            path,
            &cfg,
            &registry,
            cfg_path.is_file().then_some(cfg_path.as_path()),
        )
    }

    fn pillar<'a>(report: &'a ReadinessReport, id: &str) -> &'a PillarResult {
        report
            .pillars
            .iter()
            .find(|p| p.id == id)
            .unwrap_or_else(|| panic!("missing pillar {id}"))
    }

    fn check<'a>(report: &'a ReadinessReport, pillar_id: &str, check_id: &str) -> &'a ReadinessCheck {
        pillar(report, pillar_id)
            .checks
            .iter()
            .find(|c| c.id == check_id)
            .unwrap_or_else(|| panic!("missing check {pillar_id}/{check_id}"))
    }

    fn seed_tier1_python(repo: &TempRepo) {
        repo.write(".gitignore", ".env\n.env.*\n!.env.example\n");
        repo.write("app.py", "def add(a, b):\n    return a + b\n");
        repo.write(
            "test_app.py",
            "from app import add\ndef test_add():\n    assert add(1, 2) == 3\n",
        );
        repo.write(
            ".claude/settings.json",
            r#"{
              "hooks": {
                "Stop": [{ "hooks": [{ "type": "command", "command": "keenrule hook-stop --agent claude" }] }],
                "PreToolUse": [{ "matcher": "Bash|PowerShell", "hooks": [{ "type": "command", "command": "keenrule hook-pretool --agent claude" }] }]
              }
            }"#,
        );
    }

    fn seed_tier2_python(repo: &TempRepo) {
        seed_tier1_python(repo);
        repo.write(
            ".claude/settings.json",
            r#"{
              "permissions": {
                "deny": ["Read(.env)", "Read(.env.*)"]
              },
              "hooks": {
                "Stop": [{ "hooks": [{ "type": "command", "command": "keenrule hook-stop --agent claude" }] }],
                "PreToolUse": [{ "matcher": "Bash|PowerShell", "hooks": [{ "type": "command", "command": "keenrule hook-pretool --agent claude" }] }]
              }
            }"#,
        );
        repo.write(
            "pyproject.toml",
            "[project]\nname = \"demo\"\ndependencies = [\"fastapi>=0.115\"]\n",
        );
        repo.write("uv.lock", "version = 1\n");
        repo.write(
            ".github/workflows/ci.yml",
            r#"name: CI
on:
  pull_request:
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - run: pytest
      - run: keenrule check --base origin/main
"#,
        );
    }

    fn seed_tier3_python(repo: &TempRepo) {
        seed_tier2_python(repo);
        repo.write(
            ".claude/settings.json",
            r#"{
              "permissions": {
                "deny": ["Read(.env)", "Read(.env.*)"]
              },
              "sandbox": { "enabled": true },
              "hooks": {
                "Stop": [{ "hooks": [{ "type": "command", "command": "keenrule hook-stop --agent claude" }] }],
                "PreToolUse": [{ "matcher": "Bash|PowerShell", "hooks": [{ "type": "command", "command": "keenrule hook-pretool --agent claude" }] }]
              }
            }"#,
        );
        repo.write("CLAUDE.md", "# Build & Test\nRun `pytest` and `keenrule check`.\n");
        repo.write(".github/CODEOWNERS", "* @platform-team\n");
        repo.write(".keenrule.toml", "[checks]\ndiff_size = true\n");
    }

    #[test]
    fn tier0_for_missing_tests_or_missing_gitignore_or_permission_bypass() {
        let bare = TempRepo::new("tier0-bare");
        bare.write("app.py", "def run():\n    return 1\n");
        let report = assess(&bare);
        assert_eq!(report.tier, 0);
        assert_eq!(report.tier_label, "Unsafe for Autonomous Agents");
        assert_eq!(pillar(&report, "secret-state-hygiene").status, PillarStatus::Fail);
        assert_eq!(pillar(&report, "verification-loop").status, PillarStatus::Fail);
        assert!(!report.next_steps.is_empty());

        // Active permission bypass in settings.local.json demotes Tier 3 -> Tier 0.
        let bypass = TempRepo::new("tier0-bypass-local");
        seed_tier3_python(&bypass);
        bypass.write(
            ".claude/settings.local.json",
            r#"{ "permissions": { "defaultMode": "bypassPermissions" } }"#,
        );
        let report = assess(&bypass);
        assert_eq!(report.tier, 0);
        assert_eq!(pillar(&report, "agent-containment").status, PillarStatus::Fail);

        // disableAllHooks: true also demotes to Tier 0 and invalidates Claude hook presence.
        let disabled = TempRepo::new("tier0-disable-hooks");
        seed_tier3_python(&disabled);
        disabled.write(
            ".claude/settings.json",
            r#"{
              "disableAllHooks": true,
              "permissions": { "deny": ["Read(.env)"] },
              "hooks": {
                "Stop": [{ "hooks": [{ "type": "command", "command": "keenrule hook-stop --agent claude" }] }]
              }
            }"#,
        );
        let report = assess(&disabled);
        assert_eq!(report.tier, 0);
        assert_eq!(check(&report, "agent-containment", "keenrule-hooks").status, PillarStatus::Warn);
        assert_eq!(
            check(&report, "agent-containment", "permission-bypasses").status,
            PillarStatus::Fail
        );
    }

    #[test]
    fn tier1_guarded_local_editing() {
        let repo = TempRepo::new("tier1");
        seed_tier1_python(&repo);
        let report = assess(&repo);
        assert_eq!(report.tier, 1, "{report:?}");
        assert_eq!(report.tier_label, "Guarded Local Editing");
        assert_eq!(pillar(&report, "secret-state-hygiene").status, PillarStatus::Pass);
        assert_eq!(pillar(&report, "reproducibility").status, PillarStatus::NotApplicable);
        assert_eq!(pillar(&report, "operational-signals").status, PillarStatus::NotApplicable);
    }

    #[test]
    fn tier2_pr_gated_agent_workflow() {
        let repo = TempRepo::new("tier2");
        seed_tier2_python(&repo);
        let report = assess(&repo);
        assert_eq!(report.tier, 2, "{report:?}");
        assert_eq!(report.tier_label, "PR-Gated Agent Workflow");
        assert_eq!(check(&report, "ci-gate-integrity", "pr-ci-workflow").status, PillarStatus::Pass);
        assert_eq!(check(&report, "ci-gate-integrity", "ci-runs-tests").status, PillarStatus::Pass);
        assert_eq!(check(&report, "ci-gate-integrity", "ci-runs-keenrule").status, PillarStatus::Pass);
        assert_eq!(check(&report, "ci-gate-integrity", "ci-security").status, PillarStatus::Pass);
        assert_eq!(check(&report, "ci-gate-integrity", "codeowners").status, PillarStatus::Warn);
        assert_eq!(check(&report, "verification-loop", "diff-size").status, PillarStatus::Warn);
        assert_eq!(pillar(&report, "reproducibility").status, PillarStatus::Pass);

        // PR CI with `keenrule check` alone (no test command) must NOT reach Tier 2.
        repo.write(
            ".github/workflows/ci.yml",
            r#"name: CI
on:
  pull_request:
jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - run: keenrule check --base origin/main
"#,
        );
        let no_tests_ci = assess(&repo);
        assert_eq!(no_tests_ci.tier, 1, "PR CI without tests must not reach Tier 2");
        assert_eq!(
            check(&no_tests_ci, "ci-gate-integrity", "ci-runs-tests").status,
            PillarStatus::Warn
        );

        // Unpinned action introduces KEEN008 error and drops Tier 2 back to Tier 1.
        repo.write(
            ".github/workflows/ci.yml",
            "name: CI\non: pull_request\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: pytest\n      - run: keenrule check\n",
        );
        let downgraded = assess(&repo);
        assert_eq!(downgraded.tier, 1);
        assert_eq!(pillar(&downgraded, "ci-gate-integrity").status, PillarStatus::Fail);
    }

    #[test]
    fn tier3_hardened_repo_posture_and_json_schema_stability() {
        let repo = TempRepo::new("tier3");
        seed_tier3_python(&repo);
        let report = assess(&repo);
        assert_eq!(report.tier, 3, "{report:?}");
        assert_eq!(report.tier_label, "Hardened Repo Posture");
        assert_eq!(report.schema_version, "1.0");
        assert_eq!(report.tool, "keenrule");
        assert_eq!(report.pillars.len(), 6);
        assert_eq!(report.unverifiable_locally.len(), 4);
        assert!(report.next_steps.is_empty());
        assert_eq!(check(&report, "ci-gate-integrity", "codeowners").status, PillarStatus::Pass);
        assert_eq!(check(&report, "verification-loop", "diff-size").status, PillarStatus::Pass);

        let json_str = serde_json::to_string(&report).unwrap();
        let val: Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(val["schema_version"], "1.0");
        assert_eq!(val["tool"], "keenrule");
        assert_eq!(val["tier"], 3);
        assert!(val["pillars"].is_array());
        assert!(val["unverifiable_locally"].is_array());

        let human = render_human(&report);
        assert!(human.contains("keenrule readiness — Tier 3: Hardened Repo Posture"));
        assert!(human.contains("Unverifiable locally (check in SCM / Cloud / Keenrule Cloud):"));

        // Advisory `claude-sandbox` missing must NOT block Tier 3, while partial `.gitignore` DOES.
        repo.write(
            ".claude/settings.json",
            r#"{
              "permissions": { "deny": ["Read(.env)", "Read(.env.*)"] },
              "hooks": {
                "Stop": [{ "hooks": [{ "type": "command", "command": "keenrule hook-stop --agent claude" }] }]
              }
            }"#,
        );
        let no_sandbox = assess(&repo);
        assert_eq!(no_sandbox.tier, 3, "advisory sandbox should not block Tier 3");
        assert_eq!(
            check(&no_sandbox, "agent-containment", "claude-sandbox").status,
            PillarStatus::Warn
        );

        repo.write(".gitignore", ".env\n");
        let partial_gi = assess(&repo);
        assert_eq!(partial_gi.tier, 2, "partial .gitignore must block Tier 3");
    }

    #[test]
    fn tracked_env_and_tfstate_demote_to_tier0_while_env_example_passes() {
        let repo = TempRepo::new("tracked-secrets");
        seed_tier3_python(&repo);
        repo.init_git();
        repo.write(".env.example", "API_KEY=changeme\n");
        repo.git_add(&[".env.example"]);

        let clean = assess(&repo);
        assert_eq!(clean.tier, 3, "{clean:?}");
        assert_eq!(pillar(&clean, "secret-state-hygiene").status, PillarStatus::Pass);

        repo.write(".env.local", "SECRET=real\n");
        repo.git_add(&["-f", ".env.local"]);
        let env_fail = assess(&repo);
        assert_eq!(env_fail.tier, 0, "{env_fail:?}");
        assert_eq!(pillar(&env_fail, "secret-state-hygiene").status, PillarStatus::Fail);

        let tf_repo = TempRepo::new("tracked-tfstate");
        seed_tier3_python(&tf_repo);
        tf_repo.write(".gitignore", ".env*\n*.tfstate*\n");
        tf_repo.init_git();
        tf_repo.write("infra/terraform.tfstate", "{}\n");
        tf_repo.git_add(&["-f", "infra/terraform.tfstate"]);
        let tf_fail = assess(&tf_repo);
        assert_eq!(tf_fail.tier, 0, "{tf_fail:?}");
        assert_eq!(pillar(&tf_fail, "secret-state-hygiene").status, PillarStatus::Fail);
    }

    #[test]
    fn no_code_docs_only_repo_is_not_trapped_at_tier0() {
        let repo = TempRepo::new("no-code");
        repo.write("README.md", "# Docs only\n");
        repo.write(".gitignore", ".env*\n!.env.example\n");
        repo.write(
            ".agents/hooks.json",
            r#"{ "keenrule-guardrail": { "Stop": [{ "type": "command", "command": "keenrule hook-antigravity-stop" }] } }"#,
        );
        let report = assess(&repo);
        assert_eq!(report.tier, 1, "no-code repo with hooks + gitignore should reach Tier 1: {report:?}");
        assert_eq!(
            check(&report, "verification-loop", "test-harness").status,
            PillarStatus::NotApplicable
        );
    }

    #[test]
    fn gitignore_combines_root_and_subdir_and_requires_variant_coverage() {
        let repo = TempRepo::new("gitignore-variants");
        seed_tier1_python(&repo);
        repo.write(".gitignore", ".env\n");
        let bare = assess(&repo);
        assert_eq!(pillar(&bare, "secret-state-hygiene").status, PillarStatus::Warn);

        repo.write(".gitignore", "*.env*\n");
        let wildcard = assess(&repo);
        assert_eq!(pillar(&wildcard, "secret-state-hygiene").status, PillarStatus::Pass);

        repo.write("infra/main.tf", "provider \"aws\" {}\n");
        repo.write(".gitignore", ".env*\n*.tfstate\n");
        let tf_bare = assess(&repo);
        assert_eq!(pillar(&tf_bare, "secret-state-hygiene").status, PillarStatus::Warn);

        repo.write(".gitignore", ".env*\n*.tfstate\n*.tfstate.*\n");
        let tf_full = assess(&repo);
        assert_eq!(pillar(&tf_full, "secret-state-hygiene").status, PillarStatus::Pass);

        // Subdir run inherits git-root .gitignore, .keenrule.toml, hooks, AGENTS.md, AND catches root bypasses!
        let mono = TempRepo::new("subdir-gitignore");
        mono.init_git();
        mono.write(".gitignore", ".env*\n!.env.example\n");
        mono.write(".keenrule.toml", "[checks]\ndiff_size = true\n");
        mono.write("AGENTS.md", "# Rules\nRun tests.\n");
        mono.write(
            ".claude/settings.json",
            r#"{ "hooks": { "Stop": [{ "hooks": [{ "type": "command", "command": "keenrule hook-stop --agent claude" }] }] } }"#,
        );
        mono.write("apps/web/.gitignore", "dist/\n");
        mono.write("apps/web/app.py", "def hi():\n    return 1\n");
        mono.write(
            "apps/web/test_app.py",
            "from app import hi\ndef test_hi():\n    assert hi() == 1\n",
        );
        let sub_report = assess_path(&mono.path().join("apps/web"));
        assert_eq!(pillar(&sub_report, "secret-state-hygiene").status, PillarStatus::Pass);
        assert_eq!(check(&sub_report, "verification-loop", "keenrule-config").status, PillarStatus::Pass);
        assert_eq!(check(&sub_report, "agent-containment", "keenrule-hooks").status, PillarStatus::Pass);
        assert_eq!(
            check(&sub_report, "agent-containment", "agent-instructions").status,
            PillarStatus::Pass
        );

        // Root-level `.claude/settings.local.json` bypass MUST be caught from a subdir run.
        mono.write(
            ".claude/settings.local.json",
            r#"{ "permissions": { "allow": ["Bash(*)"] } }"#,
        );
        let sub_bypass = assess_path(&mono.path().join("apps/web"));
        assert_eq!(sub_bypass.tier, 0);
        assert_eq!(
            check(&sub_bypass, "agent-containment", "permission-bypasses").status,
            PillarStatus::Fail
        );
    }

    #[test]
    fn stack_conditional_operational_signals_include_sql_without_migrations_warn() {
        let repo = TempRepo::new("ops-stacks");
        seed_tier2_python(&repo);
        repo.write(".gitignore", ".env*\n*.tfstate*\n");
        repo.write("infra/main.tf", "provider \"aws\" {}\n");
        repo.write("infra/.terraform.lock.hcl", "# lock\n");
        repo.write("db/schema.sql", "CREATE TABLE items (id int);\n");
        repo.write(
            "k8s/deploy.yaml",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n        - name: web\n          image: nginx:1.27\n",
        );

        let report = assess(&repo);
        let ops = pillar(&report, "operational-signals");
        assert_eq!(ops.status, PillarStatus::Warn, "{ops:?}");
        assert_eq!(report.tier, 2, "{report:?}");
        assert_eq!(check(&report, "operational-signals", "sql-migrations").status, PillarStatus::Warn);

        repo.write("supabase/migrations/001_init.sql", "CREATE TABLE items (id int);\n");
        repo.write(
            "infra/backend.tf",
            "terraform {\n  backend \"s3\" {\n    bucket = \"state\"\n    use_lockfile = true\n  }\n}\n",
        );
        repo.write(
            "k8s/deploy.yaml",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n        - name: web\n          image: nginx:1.27\n          readinessProbe:\n            httpGet:\n              path: /healthz\n              port: 8080\n          livenessProbe:\n            httpGet:\n              path: /healthz\n              port: 8080\n---\napiVersion: policy/v1\nkind: PodDisruptionBudget\nmetadata:\n  name: web-pdb\n",
        );
        let healthy = assess(&repo);
        assert_eq!(pillar(&healthy, "operational-signals").status, PillarStatus::Pass);
    }

    #[test]
    fn terraform_child_modules_do_not_require_lockfile_while_root_modules_do() {
        let repo = TempRepo::new("tf-modules");
        seed_tier1_python(&repo);
        repo.write(".gitignore", ".env*\n*.tfstate*\n");
        // Child module with `terraform { required_version = ... }` both inside AND outside `modules/`
        // must NOT require `.terraform.lock.hcl` OR a remote `backend` block.
        repo.write(
            "modules/vpc/main.tf",
            "terraform { required_version = \">= 1.6\" }\nresource \"null_resource\" \"vpc\" {}\n",
        );
        repo.write(
            "shared/net/versions.tf",
            "terraform {\n  required_version = \">= 1.6\"\n  required_providers { aws = { source = \"hashicorp/aws\" } }\n}\n",
        );
        let child_only = assess(&repo);
        assert_eq!(pillar(&child_only, "reproducibility").status, PillarStatus::NotApplicable);
        assert_eq!(
            pillar(&child_only, "operational-signals").status,
            PillarStatus::NotApplicable
        );

        // Root Terraform config with provider block DOES require `.terraform.lock.hcl` and triggers Pillar 6.
        repo.write("envs/prod/main.tf", "provider \"aws\" { region = \"us-east-1\" }\n");
        let missing_root_lock = assess(&repo);
        assert_eq!(pillar(&missing_root_lock, "reproducibility").status, PillarStatus::Warn);
        assert_eq!(
            check(&missing_root_lock, "operational-signals", "terraform-remote-backend").status,
            PillarStatus::Warn
        );

        repo.write("envs/prod/.terraform.lock.hcl", "# lock\n");
        let locked = assess(&repo);
        assert_eq!(pillar(&locked, "reproducibility").status, PillarStatus::Pass);
    }

    #[test]
    fn tsconfig_jsonc_and_empty_pyproject_and_library_cargo_edge_cases() {
        let repo = TempRepo::new("edge-cases");
        seed_tier3_python(&repo);
        repo.write("pyproject.toml", "[tool.ruff]\nline-length = 100\n");
        let _ = fs::remove_file(repo.path().join("uv.lock"));
        repo.write("Cargo.toml", "[package]\nname = \"mylib\"\nversion = \"0.1.0\"\n");
        repo.write(
            "src/lib.rs",
            "pub fn hi() -> i32 { 1 }\n#[test]\nfn it_works() { assert_eq!(hi(), 1); }\n",
        );
        // Zero-dep package.json (ESM marker only) should NOT require a lockfile.
        repo.write("package.json", r#"{ "type": "module" }"#);
        // Solution-style tsconfig referencing strict JSONC config via extends.
        repo.write(
            "tsconfig.json",
            r#"{ "files": [], "references": [{ "path": "./tsconfig.app.json" }] }"#,
        );
        repo.write("tsconfig.base.json", r#"{ "compilerOptions": { "strict": true } }"#);
        repo.write(
            "tsconfig.app.json",
            "{\n  // inherits strict from base\n  \"extends\": \"./tsconfig.base.json\",\n}\n",
        );
        let report = assess(&repo);
        assert_eq!(pillar(&report, "reproducibility").status, PillarStatus::NotApplicable);
        assert_eq!(pillar(&report, "verification-loop").status, PillarStatus::Pass);
        assert_eq!(report.tier, 3, "{report:?}");

        // Broken reference in solution-style tsconfig must warn (never silently pass).
        repo.write(
            "tsconfig.json",
            r#"{ "files": [], "references": [{ "path": "./tsconfig.missing.json" }] }"#,
        );
        let broken_ref = assess(&repo);
        assert_eq!(check(&broken_ref, "verification-loop", "tsconfig-strict").status, PillarStatus::Warn);
        assert_eq!(broken_ref.tier, 2);

        // PEP 735 [dependency-groups] triggers Python lockfile requirement.
        repo.write("pyproject.toml", "[dependency-groups]\ndev = [\"pytest>=8\"]\n");
        let pep735 = assess(&repo);
        assert_eq!(pillar(&pep735, "reproducibility").status, PillarStatus::Warn);

        // go.mod without require is skipped; go.mod with require expects go.sum.
        let go_repo = TempRepo::new("go-mod");
        seed_tier1_python(&go_repo);
        go_repo.write("go.mod", "module example.com/app\n\ngo 1.23\n");
        assert_eq!(pillar(&assess(&go_repo), "reproducibility").status, PillarStatus::NotApplicable);
        go_repo.write("go.mod", "module example.com/app\n\ngo 1.23\n\nrequire github.com/pkg/errors v0.9.1\n");
        assert_eq!(pillar(&assess(&go_repo), "reproducibility").status, PillarStatus::Warn);
        go_repo.write("go.sum", "github.com/pkg/errors v0.9.1 h1:abc=\n");
        assert_eq!(pillar(&assess(&go_repo), "reproducibility").status, PillarStatus::Pass);
    }

    #[test]
    fn ci_deploy_without_environment_or_needs_warns_advisory_only() {
        // Arbitrary YAML (pnpm-lock.yaml) without CI/Docker/K8s keeps ci-security N/A.
        let yaml_only = TempRepo::new("yaml-only");
        seed_tier1_python(&yaml_only);
        yaml_only.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
        let report = assess(&yaml_only);
        assert_eq!(
            check(&report, "ci-gate-integrity", "ci-security").status,
            PillarStatus::NotApplicable
        );

        // Comment-only .gitlab-ci.yml must NOT count as a valid PR/MR workflow.
        yaml_only.write(".gitlab-ci.yml", "# commented out pipeline\n# stages: [test]\n");
        let commented = assess(&yaml_only);
        assert_eq!(
            check(&commented, "ci-gate-integrity", "pr-ci-workflow").status,
            PillarStatus::Warn
        );

        // Copilot setup workflow must NOT satisfy pr-ci-workflow or ci-runs-keenrule.
        let copilot = TempRepo::new("copilot-setup");
        seed_tier1_python(&copilot);
        copilot.write(
            ".claude/settings.json",
            r#"{
              "permissions": { "deny": ["Read(.env)"] },
              "hooks": { "Stop": [{ "hooks": [{ "type": "command", "command": "keenrule hook-stop --agent claude" }] }] }
            }"#,
        );
        copilot.write(
            ".github/workflows/copilot-setup-steps.yml",
            r#"name: Copilot Setup Steps
on:
  pull_request:
    paths: [.github/workflows/copilot-setup-steps.yml]
jobs:
  setup:
    runs-on: ubuntu-latest
    steps:
      - run: |
          BASE_URL="https://github.com/michaelbrewer/keenrule/releases/latest/download"
          pytest --version
"#,
        );
        let copilot_report = assess(&copilot);
        assert_eq!(copilot_report.tier, 1);
        assert_eq!(
            check(&copilot_report, "ci-gate-integrity", "pr-ci-workflow").status,
            PillarStatus::Warn
        );
        assert_eq!(
            check(&copilot_report, "ci-gate-integrity", "ci-runs-keenrule").status,
            PillarStatus::Warn
        );

        // Step-level `with: environment:` and empty `needs: []` must NOT count as deploy gates.
        let deploy = TempRepo::new("deploy-gate");
        seed_tier2_python(&deploy);
        deploy.write(
            ".github/workflows/deploy.yml",
            r#"name: Deploy
on:
  push:
    branches: [main]
jobs:
  ship_empty_needs:
    runs-on: ubuntu-latest
    needs: []
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
        with:
          environment: production
      - run: terraform apply
"#,
        );
        let report = assess(&deploy);
        assert_eq!(check(&report, "ci-gate-integrity", "ci-deploy-gate").status, PillarStatus::Warn);
        assert_eq!(report.tier, 2);

        // Same-indent `needs:\n- verify` gates the deploy job cleanly.
        deploy.write(
            ".github/workflows/deploy.yml",
            r#"name: Deploy
on:
  push:
    branches: [main]
jobs:
  ship_gated:
    runs-on: ubuntu-latest
    needs:
    - verify
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - run: terraform apply
"#,
        );
        let gated = assess(&deploy);
        assert_eq!(check(&gated, "ci-gate-integrity", "ci-deploy-gate").status, PillarStatus::Pass);

        // GitLab CI deploy gates: ungated warns, `environment: production` passes.
        let gl = TempRepo::new("gitlab-deploy");
        seed_tier1_python(&gl);
        gl.write(
            ".gitlab-ci.yaml",
            "deploy:\n  needs: []\n  script:\n    - kubectl apply -f k8s/\n",
        );
        assert_eq!(
            check(&assess(&gl), "ci-gate-integrity", "ci-deploy-gate").status,
            PillarStatus::Warn
        );
        gl.write(
            ".gitlab-ci.yaml",
            "deploy:\n  environment: production\n  script:\n    - kubectl apply -f k8s/\n",
        );
        assert_eq!(
            check(&assess(&gl), "ci-gate-integrity", "ci-deploy-gate").status,
            PillarStatus::Pass
        );
    }

    #[test]
    fn deep_java_tests_workspace_lockfiles_whitespace_docs_and_ci_providers() {
        // Depth-7 Java test path must be found in both non-git dirs and git repos.
        let java = TempRepo::new("deep-java");
        java.write(".gitignore", ".env*\n");
        java.write(
            "src/main/java/com/acme/service/App.java",
            "package com.acme.service;\npublic class App { public int x() { return 1; } }\n",
        );
        java.write(
            "src/test/java/com/acme/service/AppTest.java",
            "package com.acme.service;\nimport org.junit.jupiter.api.Test;\nclass AppTest { @Test void t() {} }\n",
        );
        assert_eq!(check(&assess(&java), "verification-loop", "test-harness").status, PillarStatus::Pass);
        java.init_git();
        assert_eq!(check(&assess(&java), "verification-loop", "test-harness").status, PillarStatus::Pass);

        // Whitespace-only CLAUDE.md must warn (not pass as 1-line doc).
        java.write("CLAUDE.md", "   \n\t\n");
        assert_eq!(
            check(&assess(&java), "agent-containment", "agent-instructions").status,
            PillarStatus::Warn
        );

        // CircleCI and Azure Pipelines (respecting `pr: none`) PR workflow recognition.
        let circle = TempRepo::new("circleci");
        seed_tier1_python(&circle);
        circle.write(
            ".circleci/config.yml",
            "version: 2.1\njobs:\n  test:\n    steps:\n      - run: pytest\n      - run: keenrule check\n",
        );
        assert_eq!(check(&assess(&circle), "ci-gate-integrity", "pr-ci-workflow").status, PillarStatus::Pass);
        assert_eq!(check(&assess(&circle), "ci-gate-integrity", "ci-runs-tests").status, PillarStatus::Pass);
        assert_eq!(check(&assess(&circle), "ci-gate-integrity", "ci-runs-keenrule").status, PillarStatus::Pass);

        let azure = TempRepo::new("azure");
        seed_tier1_python(&azure);
        azure.write("azure-pipelines.yml", "pr: none\nsteps:\n  - script: pytest\n");
        assert_eq!(check(&assess(&azure), "ci-gate-integrity", "pr-ci-workflow").status, PillarStatus::Warn);
        azure.write("azure-pipelines.yml", "steps:\n  - script: pytest\n  - script: keenrule check\n");
        assert_eq!(check(&assess(&azure), "ci-gate-integrity", "pr-ci-workflow").status, PillarStatus::Pass);

        // Nested workspace lockfiles (JS pnpm, Cargo workspace, Python uv workspace) resolve up to git root.
        let ws = TempRepo::new("workspaces");
        ws.init_git();
        ws.write(".gitignore", ".env*\n");
        ws.write("pnpm-workspace.yaml", "packages:\n  - 'packages/*'\n");
        ws.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
        ws.write(
            "packages/web/package.json",
            r#"{ "name": "web", "dependencies": { "react": "^19.0.0" } }"#,
        );
        ws.write("Cargo.toml", "[workspace]\nmembers = [\"crates/cli\"]\n");
        ws.write("Cargo.lock", "# lock\n");
        ws.write("crates/cli/Cargo.toml", "[package]\nname = \"cli\"\nversion = \"0.1.0\"\n");
        ws.write("crates/cli/src/main.rs", "fn main() {}\n");
        ws.write("uv.lock", "version = 1\n");
        ws.write(
            "services/ml/pyproject.toml",
            "[project]\nname = \"ml\"\ndependencies = [\"numpy>=2\"]\n",
        );
        assert_eq!(pillar(&assess(&ws), "reproducibility").status, PillarStatus::Pass);
        // Subdir readiness run also resolves workspace lockfile at git root.
        assert_eq!(
            pillar(&assess_path(&ws.path().join("services/ml")), "reproducibility").status,
            PillarStatus::Pass
        );
        assert_eq!(
            pillar(&assess_path(&ws.path().join("packages/web")), "reproducibility").status,
            PillarStatus::Pass
        );
    }

    #[test]
    fn detects_git_pre_commit_and_worktree_commondir_hooks_and_agent_targets() {
        // Normal git pre-commit hook satisfies Tier 1 hook prerequisite.
        let repo = TempRepo::new("git-precommit");
        repo.init_git();
        repo.write(".gitignore", ".env*\n");
        repo.write("app.py", "def f():\n    return 1\n");
        repo.write("test_app.py", "from app import f\ndef test_f():\n    assert f() == 1\n");
        repo.write(".git/hooks/pre-commit", "#!/bin/sh\nkeenrule check --staged\n");
        let report = assess(&repo);
        assert_eq!(report.tier, 1);
        assert_eq!(check(&report, "agent-containment", "keenrule-hooks").status, PillarStatus::Pass);
        assert!(check(&report, "agent-containment", "keenrule-hooks").summary.contains("git"));

        // Linked git worktree resolves `<main>/.git/hooks/pre-commit` via `commondir`.
        let wt_base = TempRepo::new("wt-commondir");
        let common_git = wt_base.path().join("main/.git");
        let wt_git = common_git.join("worktrees/feat");
        let wt_root = wt_base.path().join("wt");
        fs::create_dir_all(common_git.join("hooks")).unwrap();
        fs::create_dir_all(&wt_git).unwrap();
        fs::create_dir_all(&wt_root).unwrap();
        fs::write(common_git.join("hooks/pre-commit"), "#!/bin/sh\nkeenrule check --staged\n").unwrap();
        fs::write(wt_git.join("commondir"), "../..\n").unwrap();
        fs::write(wt_root.join(".git"), format!("gitdir: {}\n", wt_git.display())).unwrap();
        fs::write(wt_root.join(".gitignore"), ".env*\n").unwrap();
        fs::write(wt_root.join("app.py"), "def x():\n    return 1\n").unwrap();
        fs::write(wt_root.join("test_app.py"), "from app import x\ndef test_x():\n    assert x() == 1\n").unwrap();
        let wt_report = assess_path(&wt_root);
        assert_eq!(wt_report.tier, 1, "{wt_report:?}");
        assert!(check(&wt_report, "agent-containment", "keenrule-hooks").summary.contains("git"));

        // Codex-only repo recommends `--target codex` instead of `--target claude`.
        let codex = TempRepo::new("codex-target");
        codex.write(".gitignore", ".env*\n");
        codex.write(".codex/config.toml", "approval_policy = \"on-request\"\n");
        codex.write("app.py", "def f():\n    return 1\n");
        codex.write("test_app.py", "from app import f\ndef test_f():\n    assert f() == 1\n");
        let codex_report = assess(&codex);
        assert!(
            codex_report
                .next_steps
                .iter()
                .any(|s| s.command == "keenrule hooks install --target codex"),
            "{:?}",
            codex_report.next_steps
        );
    }

    #[test]
    fn final_review_edge_cases_across_all_pillars() {
        // 1. Multi-root Terraform backend: unlocked envs/dev must NOT be hidden by locked envs/prod.
        let tf = TempRepo::new("multi-tf");
        seed_tier1_python(&tf);
        tf.write(".gitignore", ".env*\n*.tfstate*\n");
        tf.write(
            "envs/prod/main.tf",
            "provider \"aws\" {}\nterraform { backend \"s3\" { bucket = \"b\" use_lockfile = true } }\n",
        );
        tf.write("envs/prod/.terraform.lock.hcl", "# lock\n");
        tf.write("envs/dev/main.tf", "provider \"aws\" {}\n");
        tf.write("envs/dev/.terraform.lock.hcl", "# lock\n");
        assert_eq!(
            check(&assess(&tf), "operational-signals", "terraform-remote-backend").status,
            PillarStatus::Warn
        );

        // 2. Multi-line empty `needs:\n      []` and `environment:\n      {}` must stay ungated.
        let ml = TempRepo::new("multiline-empty-gate");
        seed_tier2_python(&ml);
        ml.write(
            ".github/workflows/deploy.yml",
            "name: Deploy\non: push\njobs:\n  ship:\n    runs-on: ubuntu-latest\n    needs:\n      []\n    environment:\n      {}\n    steps:\n      - run: terraform apply\n",
        );
        assert_eq!(
            check(&assess(&ml), "ci-gate-integrity", "ci-deploy-gate").status,
            PillarStatus::Warn
        );

        // 3. Subdir run catches tracked `.env` at git repo root.
        let sub = TempRepo::new("subdir-tracked-env");
        sub.init_git();
        sub.write(".gitignore", ".env*\n");
        sub.write(".env", "SECRET=leaked\n");
        sub.git_add(&["-f", ".env"]);
        sub.write("apps/web/app.py", "def ok():\n    return 1\n");
        sub.write("apps/web/test_app.py", "from app import ok\ndef test_ok():\n    assert ok() == 1\n");
        let sub_report = assess_path(&sub.path().join("apps/web"));
        assert_eq!(sub_report.tier, 0);
        assert_eq!(
            check(&sub_report, "secret-state-hygiene", "tracked-sensitive-files").status,
            PillarStatus::Fail
        );

        // 4. Strict claude-permissions-deny: rejects Write(.env) and Read(.env.example).
        let deny = TempRepo::new("strict-deny");
        seed_tier2_python(&deny);
        deny.write(
            ".claude/settings.json",
            r#"{
              "permissions": { "deny": ["Write(.env)", "Read(.env.example)"] },
              "hooks": { "Stop": [{ "hooks": [{ "type": "command", "command": "keenrule hook-stop --agent claude" }] }] }
            }"#,
        );
        let deny_report = assess(&deny);
        assert_eq!(deny_report.tier, 1);
        assert_eq!(
            check(&deny_report, "agent-containment", "claude-permissions-deny").status,
            PillarStatus::Warn
        );

        // 5. Empty/false `"workspaces"` in root package.json must NOT satisfy nested lockfile lookup.
        let ws = TempRepo::new("empty-workspaces");
        seed_tier1_python(&ws);
        ws.write("package.json", r#"{ "name": "root", "workspaces": [] }"#);
        ws.write("package-lock.json", "{}\n");
        ws.write("packages/web/package.json", r#"{ "name": "web", "dependencies": { "react": "19" } }"#);
        assert_eq!(pillar(&assess(&ws), "reproducibility").status, PillarStatus::Warn);
        ws.write("package.json", r#"{ "name": "root", "workspaces": { "packages": ["packages/*"] } }"#);
        assert_eq!(pillar(&assess(&ws), "reproducibility").status, PillarStatus::Pass);

        // 6. Package-install commands (`pip install pytest`, `npm install jest`) must NOT pass ci-runs-tests,
        //    while chained `npm ci && npm test` DOES pass.
        let inst = TempRepo::new("install-not-test");
        seed_tier2_python(&inst);
        inst.write(
            ".github/workflows/ci.yml",
            "name: CI\non: pull_request\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4\n      - run: pip install pytest\n      - run: keenrule check\n",
        );
        assert_eq!(check(&assess(&inst), "ci-gate-integrity", "ci-runs-tests").status, PillarStatus::Warn);
        assert_eq!(assess(&inst).tier, 1);
        inst.write(
            ".github/workflows/ci.yml",
            "name: CI\non: pull_request\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4\n      - run: npm ci && npm test\n      - run: keenrule check\n",
        );
        assert_eq!(check(&assess(&inst), "ci-gate-integrity", "ci-runs-tests").status, PillarStatus::Pass);

        // 7 & 8. 4-file solution + extends tsconfig chain succeeds (depth guard = 8), and non-K8s YAML
        //        is not cached in ci_yaml_contents.
        let deep_ts = TempRepo::new("deep-tsconfig");
        seed_tier3_python(&deep_ts);
        deep_ts.write("tsconfig.json", r#"{ "files": [], "references": [{ "path": "./tsconfig.app.json" }] }"#);
        deep_ts.write("tsconfig.app.json", r#"{ "extends": "./tsconfig.l1.json" }"#);
        deep_ts.write("tsconfig.l1.json", r#"{ "extends": "./tsconfig.l2.json" }"#);
        deep_ts.write("tsconfig.l2.json", r#"{ "compilerOptions": { "strict": true } }"#);
        deep_ts.write("mkdocs.yml", "site_name: demo\n");
        deep_ts.write("infra/main.tf", "resource \"x\" \"y\" {\n  user_data = <<-EOF\n    # don't break\n  EOF\n}\nvariable \"kept\" {}\n");
        let cfg = Config::default();
        let reg = LanguageRegistry::build(&cfg).unwrap();
        let scanned = scan_repo(deep_ts.path(), None, &cfg, &reg);
        assert!(!scanned.ci_yaml_contents.contains_key("mkdocs.yml"));
        assert!(scanned.tf_by_dir["infra"].iter().any(|s| s.contains("variable \"kept\"")));
        assert_eq!(check(&assess(&deep_ts), "verification-loop", "tsconfig-strict").status, PillarStatus::Pass);
    }
}
