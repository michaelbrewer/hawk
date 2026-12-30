pub mod cache;
pub mod checks;
pub mod ci_sec;
pub mod config;
pub mod coverage;
pub mod dashboard;
pub mod fix;
pub mod git;
pub mod hooks;
pub mod issues;
pub mod lang;
pub mod lsp;
pub mod mcp;
pub mod parse;
pub mod plugins;
pub mod policy;
pub mod report;
pub mod sarif;
pub mod secrets;
pub mod wizard;

use checks::{CheckOptions, run_checks};
use config::Config;
use lang::LanguageRegistry;
use policy::PolicyOutcome;
use std::path::{Path, PathBuf};

/// Loads `.hawk.toml` (falling back to the git repository root when run from a monorepo subdir)
/// and builds the compiled `LanguageRegistry`.
pub fn load_config_and_registry(
    root: &Path,
    config_opt: Option<PathBuf>,
) -> Result<(Config, LanguageRegistry), String> {
    let cfg_path = config_opt.unwrap_or_else(|| {
        let local = root.join(".hawk.toml");
        if local.exists() {
            local
        } else if let Some(gr) = git::repo_root(root) {
            gr.join(".hawk.toml")
        } else {
            local
        }
    });
    let cfg = Config::load(&cfg_path)?;
    let registry = LanguageRegistry::build(&cfg)?;
    Ok((cfg, registry))
}

/// Resolves the baseline path for a repository using CLI override, `.hawk.toml`, or `.hawk-baseline.json`.
pub fn resolve_baseline_path(
    root: &Path,
    cfg: &Config,
    baseline_opt: Option<PathBuf>,
) -> PathBuf {
    baseline_opt.unwrap_or_else(|| {
        cfg.policy
            .baseline_file
            .as_ref()
            .map(|s| root.join(s))
            .unwrap_or_else(|| root.join(".hawk-baseline.json"))
    })
}

/// Shared end-to-end execution pipeline used by CLI commands, hooks, and the MCP server:
/// load config + registry -> run checks -> load baseline -> apply policy & ratcheting.
pub fn run_with_policy(
    opts: &CheckOptions,
    config_opt: Option<PathBuf>,
    baseline_opt: Option<PathBuf>,
    no_baseline: bool,
) -> Result<PolicyOutcome, String> {
    let (cfg, registry) = load_config_and_registry(&opts.root, config_opt)?;
    let raw_report = run_checks(opts, &cfg, &registry)?;
    let baseline_data = if no_baseline {
        None
    } else {
        let bp = resolve_baseline_path(&opts.root, &cfg, baseline_opt);
        policy::load_baseline(&bp)?
    };
    let today = policy::current_date_ymd();
    Ok(policy::apply_policy(
        raw_report,
        &cfg.policy,
        baseline_data.as_ref(),
        &today,
    ))
}
