pub mod agent_cfg;
pub mod analyzers;
pub mod boundary;
pub mod cache;
pub mod checks;
pub mod ci_sec;
pub mod config;
pub mod coverage;
pub mod dashboard;
pub mod deps;
pub mod destructive;
pub mod diff_size;
pub mod escape;
pub mod exposure;
pub mod fix;
pub mod git;
pub mod hooks;
pub mod integrity;
pub mod issues;
pub mod lang;
pub mod lsp;
pub mod mcp;
pub mod mocking;
pub mod parse;
pub mod plugins;
pub mod policy;
pub mod readiness;
pub mod report;
pub mod review;
pub mod sarif;
pub mod secrets;
pub mod slop;
pub mod special;
pub mod strictness;
pub mod swallow;
pub mod tamper;
pub mod wizard;

use checks::{CheckOptions, run_checks};
use config::Config;
use lang::LanguageRegistry;
use policy::PolicyOutcome;
use std::path::{Path, PathBuf};

/// Loads `.keenrule.toml` (falling back to the git repository root when run from a monorepo subdir)
/// and builds the compiled `LanguageRegistry`.
pub fn load_config_and_registry(
    root: &Path,
    config_opt: Option<PathBuf>,
) -> Result<(Config, LanguageRegistry), String> {
    let cfg_path = config_opt.unwrap_or_else(|| {
        let local = root.join(".keenrule.toml");
        if local.exists() {
            local
        } else if let Some(gr) = git::repo_root(root) {
            gr.join(".keenrule.toml")
        } else {
            local
        }
    });
    let cfg = Config::load(&cfg_path)?;
    let registry = LanguageRegistry::build(&cfg)?;
    Ok((cfg, registry))
}

/// Resolves the baseline path for a repository using CLI override, `.keenrule.toml`, or `.keenrule-baseline.json`.
pub fn resolve_baseline_path(root: &Path, cfg: &Config, baseline_opt: Option<PathBuf>) -> PathBuf {
    baseline_opt.unwrap_or_else(|| {
        cfg.policy
            .baseline_file
            .as_ref()
            .map(|s| root.join(s))
            .unwrap_or_else(|| root.join(".keenrule-baseline.json"))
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
    let current_cfg = if opts.staged && config_opt.is_none() {
        tamper::load_current_config(&opts.root, None, true)?
    } else {
        load_config_and_registry(&opts.root, config_opt.clone())?.0
    };
    let snapshot =
        tamper::load_base_snapshot(&opts.root, &opts.base_ref, opts.staged, &current_cfg);
    let cfg = snapshot
        .as_ref()
        .map(|snap| tamper::enforcement_config(&snap.config, &current_cfg))
        .unwrap_or_else(|| current_cfg.clone());
    let registry = LanguageRegistry::build(&cfg)?;
    let raw_report = run_checks(opts, &current_cfg, &registry)?;

    let current_baseline = if no_baseline {
        None
    } else {
        tamper::load_current_baseline(
            &opts.root,
            &current_cfg,
            baseline_opt.as_deref(),
            opts.staged,
        )?
    };
    let changes = tamper::list_changes(&opts.root, &opts.base_ref, opts.staged)?;
    let changed = tamper::changed_file_set(&changes);
    let baseline_data = if no_baseline {
        None
    } else if snapshot.is_some() {
        tamper::enforcement_baseline(
            snapshot.as_ref().and_then(|s| s.baseline.as_ref()),
            current_baseline.as_ref(),
            &changed,
            &raw_report.findings,
        )
    } else {
        current_baseline
    };

    let policy_cfg = snapshot
        .as_ref()
        .map(|snap| tamper::enforcement_policy(&snap.config.policy, &current_cfg.policy))
        .unwrap_or_else(|| current_cfg.policy.clone());

    let today = policy::current_date_ymd();
    let mut outcome = policy::apply_policy(
        raw_report.clone(),
        &policy_cfg,
        baseline_data.as_ref(),
        &today,
    );

    if let Some(ref snap) = snapshot {
        tamper::apply_keen010_level(&mut outcome.report.findings, &snap.config.policy);
        outcome.report = outcome.report.finalize();
    }

    Ok(outcome)
}
