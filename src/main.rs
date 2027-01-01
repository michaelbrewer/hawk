use clap::{Parser, Subcommand, ValueEnum};
use keenrule::checks::{CheckOptions, run_checks};
use keenrule::config::{self, Config};
use keenrule::hooks::{self, HookTarget};
use keenrule::lang::LanguageRegistry;
use keenrule::report::{CheckReport, Severity};
use keenrule::{
    dashboard, destructive, fix, git, issues, load_config_and_registry, lsp, mcp, plugins, policy,
    readiness, review, run_with_policy, sarif, tamper, wizard,
};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "keenrule",
    version,
    about = "Fast multi-language guardrail CLI for AI coding agents"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run guardrail checks (require-tests, no-removed-tests, require-assertions, dead-code, no-secrets, ci-supply-chain, tamper-detection, backend-exposure, agent-config, dependency-review, test-integrity, test-settings, test-special-casing, python-analyzers, silenced-checks, type-escape, swallowed-errors, over-mocking, diff-size, strictness-weakening, unvalidated-parse)
    Check {
        /// Repository or directory path to scan
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Git ref to diff against (default: HEAD)
        #[arg(long, default_value = "HEAD")]
        base: String,

        /// Inspect staged git changes only (ideal for pre-commit hooks)
        #[arg(long)]
        staged: bool,

        /// Scan all files in the repository for assertions, dead code, secrets, and CI/container supply-chain risks
        #[arg(long)]
        all: bool,

        /// Run only specific checks (comma-separated: require-tests,no-removed-tests,require-assertions,dead-code,no-secrets,ci-supply-chain,tamper-detection,backend-exposure,agent-config,dependency-review,test-integrity,test-settings,test-special-casing,python-analyzers,silenced-checks,type-escape,swallowed-errors,over-mocking,diff-size,strictness-weakening,unvalidated-parse)
        #[arg(long, value_delimiter = ',')]
        only: Option<Vec<String>>,

        /// Skip specific checks (comma-separated)
        #[arg(long, value_delimiter = ',')]
        skip: Vec<String>,

        /// Output format: human (default), json, or sarif
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        format: OutputFormat,

        /// Write a self-contained offline HTML web dashboard to this path
        #[arg(long)]
        dashboard: Option<PathBuf>,

        /// Upload canonical CheckReport JSON to a hosted Keenrule Cloud control plane (POST <url>/v1/reports; uses KEENRULE_API_KEY)
        #[arg(long)]
        upload: Option<String>,

        /// Path to a baseline file to ratchet legacy findings (defaults to policy.baseline_file or .keenrule-baseline.json if present)
        #[arg(long)]
        baseline: Option<PathBuf>,

        /// Ignore any existing baseline file and report all findings
        #[arg(long)]
        no_baseline: bool,

        /// Disable reading/writing the local incremental cache (.keenrule/cache.json)
        #[arg(long)]
        no_cache: bool,

        /// Path to an LCOV, Cobertura XML, or JaCoCo XML coverage report for diff line-coverage enforcement (KEEN009)
        #[arg(long)]
        coverage: Option<PathBuf>,

        /// Minimum changed-line coverage percentage required when --coverage is provided (default: 80.0)
        #[arg(long, default_value_t = 80.0)]
        min_coverage: f64,

        /// Path to config file (default: <path>/.keenrule.toml)
        #[arg(long)]
        config: Option<PathBuf>,
    },

    /// Assess static local repository readiness for safe AI coding agent workflows (non-blocking by default)
    Readiness {
        /// Repository or directory path to assess
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Output format: human (default) or json
        #[arg(long, value_enum, default_value_t = ReadinessFormat::Human)]
        format: ReadinessFormat,

        /// Optional minimum readiness tier (0..=3); exit 1 when computed tier < min-tier
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=3))]
        min_tier: Option<u8>,

        /// Path to config file (default: <path>/.keenrule.toml)
        #[arg(long)]
        config: Option<PathBuf>,
    },

    /// Snapshot current findings into a legacy baseline file for ratcheting (.keenrule-baseline.json)
    Baseline {
        /// Repository or directory path to scan
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Output path for the baseline JSON file
        #[arg(long, default_value = ".keenrule-baseline.json")]
        output: PathBuf,

        /// Path to config file
        #[arg(long)]
        config: Option<PathBuf>,
    },

    /// Install automated AI coding agent and git hooks (Antigravity, Claude Code, Cursor, Grok, Codex, Gemini CLI, Copilot, Git)
    Hooks {
        #[command(subcommand)]
        action: HooksAction,
    },

    /// List supported languages, built-in frameworks, and custom plugins
    Languages {
        /// Path to config file to include custom languages/frameworks
        #[arg(long, default_value = ".keenrule.toml")]
        config: PathBuf,
    },

    /// Create a starter or auto-detected .keenrule.toml configuration file
    Init {
        /// Target file path
        #[arg(default_value = ".keenrule.toml")]
        path: PathBuf,

        /// Overwrite existing file
        #[arg(long)]
        force: bool,

        /// Auto-detect languages, monorepo subprojects, and installed SARIF analyzers on PATH
        #[arg(long)]
        detect: bool,

        /// Run the interactive onboarding wizard (implies --detect)
        #[arg(long, short = 'i')]
        interactive: bool,

        /// Preview generated configuration and agent guidance without writing files
        #[arg(long)]
        dry_run: bool,

        /// Also write or update Keenrule guardrail guidance in AGENTS.md (opt-in)
        #[arg(long)]
        agents_md: bool,
    },

    /// Generate deduplicated, agent-ready GitHub or Linear issues from guardrail findings
    Issues {
        /// Repository or directory path to scan
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Scan all files (default: true for background cleanup issue generation)
        #[arg(long, default_value_t = true)]
        all: bool,

        /// Maximum number of grouped issues to generate (0 = unlimited)
        #[arg(long, default_value_t = 10)]
        max: usize,

        /// Issue tracker provider: github (default) or linear
        #[arg(long, value_enum, default_value_t = IssueProvider::Github)]
        provider: IssueProvider,

        /// Actually create issues via `gh` (GitHub) or Linear GraphQL API (`LINEAR_API_KEY`); omit for dry-run preview
        #[arg(long)]
        create: bool,

        /// Target GitHub repo (`owner/name`, optional when inside a GitHub repo)
        #[arg(long)]
        repo: Option<String>,

        /// Target Linear team ID (required for `--provider linear --create`)
        #[arg(long)]
        team: Option<String>,

        /// Extra labels to apply when creating GitHub issues (comma-separated)
        #[arg(long, value_delimiter = ',')]
        label: Vec<String>,

        /// Dry-run output format: markdown (default) or json
        #[arg(long, value_enum, default_value_t = IssueFormat::Markdown)]
        format: IssueFormat,

        /// Path to config file
        #[arg(long)]
        config: Option<PathBuf>,
    },

    /// Generate a cross-model review prompt containing diff metadata, findings, and static blind spots
    ReviewPrompt {
        /// Repository or directory path to scan
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Git ref to diff against (default: HEAD)
        #[arg(long, default_value = "HEAD")]
        base: String,

        /// Inspect staged git changes only
        #[arg(long)]
        staged: bool,

        /// Scan all files in the repository
        #[arg(long)]
        all: bool,

        /// Run only specific checks (comma-separated)
        #[arg(long, value_delimiter = ',')]
        only: Option<Vec<String>>,

        /// Skip specific checks (comma-separated)
        #[arg(long, value_delimiter = ',')]
        skip: Vec<String>,

        /// Path to a baseline file to ratchet legacy findings
        #[arg(long)]
        baseline: Option<PathBuf>,

        /// Ignore any existing baseline file and report all findings
        #[arg(long)]
        no_baseline: bool,

        /// Disable reading/writing the local incremental cache (.keenrule/cache.json)
        #[arg(long)]
        no_cache: bool,

        /// Path to an LCOV, Cobertura XML, or JaCoCo XML coverage report for diff line-coverage enforcement (KEEN009)
        #[arg(long)]
        coverage: Option<PathBuf>,

        /// Minimum changed-line coverage percentage required when --coverage is provided (default: 80.0)
        #[arg(long, default_value_t = 80.0)]
        min_coverage: f64,

        /// Path to config file (default: <path>/.keenrule.toml)
        #[arg(long)]
        config: Option<PathBuf>,

        /// Optional file path to write the review prompt (prints to stdout when omitted)
        #[arg(long)]
        output: Option<PathBuf>,
    },

    /// Run Keenrule as an MCP (Model Context Protocol) stdio server for AI coding agents
    Mcp,

    /// Run Keenrule as an LSP (Language Server Protocol) stdio server for VS Code, Cursor, Neovim, and Zed
    Lsp,

    /// Automatically fix supported guardrail findings (e.g. pin GitHub Actions to 40-char commit SHAs)
    Fix {
        /// Repository or directory path to fix
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Pin unpinned third-party GitHub Actions (`@v4`) to verified peeled 40-char commit SHAs
        #[arg(long)]
        pin_actions: bool,

        /// Preview changes without modifying files on disk
        #[arg(long)]
        dry_run: bool,

        /// Path to config file (default: <path>/.keenrule.toml)
        #[arg(long)]
        config: Option<PathBuf>,
    },

    /// Internal adapter invoked by Antigravity `.agents/hooks.json` Stop hook
    #[command(name = "hook-antigravity-stop", hide = true)]
    HookAntigravityStop {
        /// Optional path to scan (defaults to cwd)
        #[arg(default_value = ".")]
        path: PathBuf,
    },

    /// Internal adapter invoked by agent Stop / AfterAgent hooks
    #[command(name = "hook-stop", hide = true)]
    HookStop {
        /// Agent protocol to speak on stdout (`claude`, `cursor`, `grok`, `codex`, `gemini`, `copilot`, `antigravity`)
        #[arg(long, value_enum)]
        agent: hooks::StopAgent,

        /// Optional path to scan (defaults to cwd or hook payload cwd)
        #[arg(default_value = ".")]
        path: PathBuf,
    },

    /// Internal adapter invoked by agent pre-tool / before-shell hooks
    #[command(name = "hook-pretool", hide = true)]
    HookPretool {
        /// Agent protocol to speak on stdout (`claude`, `cursor`, `grok`, `codex`, `gemini`, `copilot`)
        #[arg(long, value_enum)]
        agent: hooks::StopAgent,

        /// Optional path to scan (defaults to cwd or hook payload cwd)
        #[arg(default_value = ".")]
        path: PathBuf,
    },
}

#[derive(Subcommand)]
enum HooksAction {
    /// Install guardrail hooks for one or all supported agents/tools
    Install {
        /// Target repo root
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Which agent/tool hook to install
        #[arg(long, value_enum, default_value_t = CliHookTarget::All)]
        target: CliHookTarget,

        /// Merge baseline `permissions.deny` rules (`.env*`, private keys, `.tfstate*`) into `.claude/settings.json` when target is `claude` or `all`
        #[arg(long)]
        harden_claude: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum CliHookTarget {
    All,
    Antigravity,
    Claude,
    Cursor,
    Grok,
    Git,
    Codex,
    Gemini,
    Copilot,
}

impl From<CliHookTarget> for HookTarget {
    fn from(t: CliHookTarget) -> Self {
        match t {
            CliHookTarget::All => HookTarget::All,
            CliHookTarget::Antigravity => HookTarget::Antigravity,
            CliHookTarget::Claude => HookTarget::Claude,
            CliHookTarget::Cursor => HookTarget::Cursor,
            CliHookTarget::Grok => HookTarget::Grok,
            CliHookTarget::Git => HookTarget::Git,
            CliHookTarget::Codex => HookTarget::Codex,
            CliHookTarget::Gemini => HookTarget::Gemini,
            CliHookTarget::Copilot => HookTarget::Copilot,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    Human,
    Json,
    Sarif,
}

#[derive(Clone, Copy, ValueEnum)]
enum ReadinessFormat {
    Human,
    Json,
}

#[derive(Clone, Copy, ValueEnum)]
enum IssueProvider {
    Github,
    Linear,
}

#[derive(Clone, Copy, ValueEnum)]
enum IssueFormat {
    Markdown,
    Json,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Check {
            path,
            base,
            staged,
            all,
            only,
            skip,
            format,
            dashboard,
            upload,
            baseline,
            no_baseline,
            no_cache,
            coverage,
            min_coverage,
            config,
        } => {
            let root = fs::canonicalize(&path).unwrap_or(path.clone());
            let opts = CheckOptions {
                root,
                base_ref: base,
                staged,
                all,
                only,
                skip,
                no_cache,
                coverage_file: coverage,
                min_coverage,
            };

            let outcome = match run_with_policy(&opts, config, baseline, no_baseline) {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("keenrule error: {e}");
                    return ExitCode::from(2);
                }
            };
            let report = outcome.report;

            if let Some(dash_path) = dashboard.as_deref()
                && let Err(e) = dashboard::write_dashboard(&report, dash_path)
            {
                eprintln!("keenrule error: {e}");
                return ExitCode::from(2);
            }

            if let Some(cloud_url) = upload.as_deref()
                && let Err(e) = upload_report(cloud_url, &report)
            {
                eprintln!("keenrule upload warning: {e}");
            }

            match format {
                OutputFormat::Json => match serde_json::to_string_pretty(&report) {
                    Ok(json) => println!("{json}"),
                    Err(e) => {
                        eprintln!("keenrule error: failed to serialize JSON: {e}");
                        return ExitCode::from(2);
                    }
                },
                OutputFormat::Sarif => match sarif::to_sarif(&report) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("keenrule error: {e}");
                        return ExitCode::from(2);
                    }
                },
                OutputFormat::Human => print_human(
                    &report,
                    dashboard.as_deref(),
                    outcome.suppressed_by_baseline,
                    outcome.fixed_since_baseline,
                    outcome.expired_waivers,
                ),
            }

            if report.passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }

        Commands::Readiness {
            path,
            format,
            min_tier,
            config,
        } => {
            if !path.exists() {
                eprintln!("keenrule error: path does not exist: {}", path.display());
                return ExitCode::from(2);
            }
            if !path.is_dir() {
                eprintln!("keenrule error: path is not a directory: {}", path.display());
                return ExitCode::from(2);
            }
            let root = fs::canonicalize(&path).unwrap_or(path.clone());
            let explicit_cfg = config.clone();
            let (cfg, registry) = match load_config_and_registry(&root, config) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("keenrule error: {e}");
                    return ExitCode::from(2);
                }
            };
            let report = readiness::assess_repo(&root, &cfg, &registry, explicit_cfg.as_deref());
            match format {
                ReadinessFormat::Json => match serde_json::to_string_pretty(&report) {
                    Ok(json) => println!("{json}"),
                    Err(e) => {
                        eprintln!("keenrule error: failed to serialize JSON: {e}");
                        return ExitCode::from(2);
                    }
                },
                ReadinessFormat::Human => print!("{}", readiness::render_human(&report)),
            }

            if let Some(required) = min_tier
                && report.tier < required
            {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }

        Commands::Baseline {
            path,
            output,
            config,
        } => {
            let root = fs::canonicalize(&path).unwrap_or(path.clone());
            let (cfg, registry) = match load_config_and_registry(&root, config) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("keenrule error: {e}");
                    return ExitCode::from(2);
                }
            };
            let opts = CheckOptions {
                root: root.clone(),
                base_ref: "HEAD".to_string(),
                staged: false,
                all: true,
                only: None,
                skip: Vec::new(),
                no_cache: false,
                coverage_file: None,
                min_coverage: 80.0,
            };
            let report = match run_checks(&opts, &cfg, &registry) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("keenrule error: {e}");
                    return ExitCode::from(2);
                }
            };
            let out_path = if output.is_absolute() {
                output
            } else {
                root.join(output)
            };
            match policy::save_baseline(&out_path, &report) {
                Ok(count) => {
                    println!(
                        "Saved {count} baseline entr{} to {} (future `keenrule check` runs will block only new violations).",
                        if count == 1 { "y" } else { "ies" },
                        out_path.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("keenrule error: {e}");
                    ExitCode::from(2)
                }
            }
        }

        Commands::Hooks { action } => match action {
            HooksAction::Install {
                path,
                target,
                harden_claude,
            } => {
                let root = fs::canonicalize(&path).unwrap_or(path);
                let opts = hooks::InstallOptions { harden_claude };
                match hooks::install_hooks_with_options(&root, target.into(), opts) {
                    Ok(written) => {
                        println!("Installed {} hook/rule file(s):", written.len());
                        for p in written {
                            println!("  - {}", p.display());
                        }
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("keenrule error: {e}");
                        ExitCode::from(2)
                    }
                }
            }
        },

        Commands::Languages { config } => {
            let cfg = match Config::load(&config) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("keenrule error: {e}");
                    return ExitCode::from(2);
                }
            };
            let registry = match LanguageRegistry::build(&cfg) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("keenrule error: {e}");
                    return ExitCode::from(2);
                }
            };
            println!(
                "{:<16} {:<26} FRAMEWORKS / TEST RUNNERS",
                "LANGUAGE", "EXTENSIONS"
            );
            println!("{}", "-".repeat(90));
            for spec in registry.all() {
                let exts = spec
                    .extensions
                    .iter()
                    .map(|e| format!(".{e}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let fws = if spec.frameworks.is_empty() {
                    "-".to_string()
                } else {
                    spec.frameworks.join(", ")
                };
                println!("{:<16} {:<26} {}", spec.display_name, exts, fws);
            }
            println!();
            println!("{:<14} {:<22} DESCRIPTION", "PLUGIN PRESET", "LANGUAGES");
            println!("{}", "-".repeat(90));
            for preset in plugins::builtin_presets() {
                let langs = if preset.languages.is_empty() {
                    "any (CI/IaC/Docker)".to_string()
                } else {
                    preset.languages.join(", ")
                };
                println!("{:<14} {:<22} {}", preset.name, langs, preset.description);
            }
            ExitCode::SUCCESS
        }

        Commands::Init {
            path,
            force,
            detect,
            interactive,
            dry_run,
            agents_md,
        } => {
            let root = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
            if detect || interactive {
                let opts = wizard::InitOptions {
                    force,
                    non_interactive: !interactive,
                    dry_run,
                    agents_md,
                };
                match wizard::run_init_wizard(&root, &path, &opts) {
                    Ok(summary) => {
                        println!("{summary}");
                        return ExitCode::SUCCESS;
                    }
                    Err(e) => {
                        eprintln!("keenrule error: {e}");
                        return ExitCode::from(2);
                    }
                }
            }
            let agents_path = root.join("AGENTS.md");
            if dry_run {
                match wizard::format_init_preview(
                    &path,
                    config::starter_toml(),
                    force,
                    agents_md.then_some(agents_path.as_path()),
                    true,
                ) {
                    Ok(preview) => {
                        print!("{preview}");
                        return ExitCode::SUCCESS;
                    }
                    Err(e) => {
                        eprintln!("keenrule error: {e}");
                        return ExitCode::from(2);
                    }
                }
            }
            if path.exists() && !force {
                eprintln!(
                    "keenrule error: {} already exists (pass --force to overwrite)",
                    path.display()
                );
                return ExitCode::from(2);
            }
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
                && let Err(e) = fs::create_dir_all(parent)
            {
                eprintln!(
                    "keenrule error: failed to create directory {}: {e}",
                    parent.display()
                );
                return ExitCode::from(2);
            }
            if let Err(e) = fs::write(&path, config::starter_toml()) {
                eprintln!("keenrule error: failed to write {}: {e}", path.display());
                return ExitCode::from(2);
            }
            println!("Created {}", path.display());
            if agents_md {
                match hooks::write_agents_md_guidance(&agents_path) {
                    Ok(action) => println!("AGENTS.md ({}): {action}", agents_path.display()),
                    Err(e) => {
                        eprintln!("keenrule error: {e}");
                        return ExitCode::from(2);
                    }
                }
            }
            ExitCode::SUCCESS
        }

        Commands::Issues {
            path,
            all,
            max,
            provider,
            create,
            repo,
            team,
            label,
            format,
            config,
        } => {
            let root = fs::canonicalize(&path).unwrap_or(path.clone());
            let opts = CheckOptions {
                root,
                base_ref: "HEAD".to_string(),
                staged: false,
                all,
                only: None,
                skip: Vec::new(),
                no_cache: false,
                coverage_file: None,
                min_coverage: 80.0,
            };
            let outcome = match run_with_policy(&opts, config, None, false) {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("keenrule error: {e}");
                    return ExitCode::from(2);
                }
            };
            let drafts = issues::build_issue_drafts(&outcome.report, max);

            if create {
                let res = match provider {
                    IssueProvider::Github => {
                        issues::create_github_issues(&drafts, repo.as_deref(), &label)
                    }
                    IssueProvider::Linear => match team.as_deref() {
                        Some(t) => issues::create_linear_issues(&drafts, t),
                        None => Err("`--team <TEAM_ID>` is required with `--provider linear --create`".to_string()),
                    },
                };
                match res {
                    Ok(summary) => {
                        println!(
                            "Created {} issue(s), skipped {} existing duplicate(s).",
                            summary.created.len(),
                            summary.skipped_duplicates.len()
                        );
                        for url in &summary.created {
                            println!("  + {url}");
                        }
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("keenrule error: {e}");
                        ExitCode::from(2)
                    }
                }
            } else {
                match format {
                    IssueFormat::Markdown => print!("{}", issues::render_markdown(&drafts)),
                    IssueFormat::Json => match serde_json::to_string_pretty(&drafts) {
                        Ok(j) => println!("{j}"),
                        Err(e) => {
                            eprintln!("keenrule error: failed to serialize issue drafts: {e}");
                            return ExitCode::from(2);
                        }
                    },
                }
                ExitCode::SUCCESS
            }
        }

        Commands::ReviewPrompt {
            path,
            base,
            staged,
            all,
            only,
            skip,
            baseline,
            no_baseline,
            no_cache,
            coverage,
            min_coverage,
            config,
            output,
        } => {
            let root = fs::canonicalize(&path).unwrap_or(path);
            let opts = CheckOptions {
                root,
                base_ref: base,
                staged,
                all,
                only,
                skip,
                no_cache,
                coverage_file: coverage,
                min_coverage,
            };
            match review::generate_review_prompt(&opts, config, baseline, no_baseline, false) {
                Ok((_outcome, prompt)) => {
                    if let Some(out_path) = output {
                        if let Err(e) = fs::write(&out_path, &prompt) {
                            eprintln!("keenrule error: failed to write {}: {e}", out_path.display());
                            return ExitCode::from(2);
                        }
                    } else {
                        print!("{prompt}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("keenrule error: {e}");
                    ExitCode::from(2)
                }
            }
        }

        Commands::Mcp => match mcp::run_stdio_server() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("keenrule error: {e}");
                ExitCode::from(2)
            }
        },

        Commands::Lsp => match lsp::run_lsp_server() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("keenrule error: {e}");
                ExitCode::from(2)
            }
        },

        Commands::Fix {
            path,
            pin_actions,
            dry_run,
            config,
        } => {
            if !pin_actions {
                eprintln!("keenrule error: specify a fixer flag (e.g. `keenrule fix --pin-actions [--dry-run]`)");
                return ExitCode::from(2);
            }
            let root = fs::canonicalize(&path).unwrap_or(path);
            let (cfg, _) = match load_config_and_registry(&root, config) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("keenrule error: {e}");
                    return ExitCode::from(2);
                }
            };
            match fix::pin_actions_in_repo(&root, &cfg, dry_run) {
                Ok(report) => {
                    let mode = if dry_run { " (dry-run)" } else { "" };
                    println!(
                        "keenrule fix{mode}: scanned {} workflow file(s), {} {} action(s) across {} file(s).",
                        report.files_scanned,
                        if dry_run { "would pin" } else { "pinned" },
                        report.actions_pinned,
                        report.files_modified
                    );
                    for ch in &report.changes {
                        println!("  - {}:{}  {} -> {}", ch.file, ch.line, ch.original, ch.pinned);
                    }
                    for w in &report.warnings {
                        eprintln!("  warning: {w}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("keenrule error: {e}");
                    ExitCode::from(2)
                }
            }
        }

        Commands::HookAntigravityStop { path } => {
            run_stop_hook(hooks::StopAgent::Antigravity, path)
        }

        Commands::HookStop { agent, path } => run_stop_hook(agent, path),

        Commands::HookPretool { agent, path } => {
            let mut stdin_buf = String::new();
            let _ = io::stdin().read_to_string(&mut stdin_buf);
            if let Some(command) = destructive::command_from_hook_payload(&stdin_buf) {
                let fallback_cwd = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
                let effective_cwd =
                    destructive::cwd_from_hook_payload(&stdin_buf).unwrap_or(fallback_cwd);
                if let Some(first_hit) =
                    destructive::classify_command(&command, Some(&effective_cwd))
                {
                    let allow = effective_pretool_allow(&effective_cwd);
                    let final_hit = if allow.is_empty() {
                        Some(first_hit)
                    } else {
                        destructive::classify_command_with_allow(
                            &command,
                            Some(&effective_cwd),
                            &allow,
                        )
                    };
                    if let Some(hit) = final_hit {
                        println!("{}", hooks::format_destructive_decision(agent, &hit.reason));
                        return ExitCode::SUCCESS;
                    }
                }
                if agent == hooks::StopAgent::Grok
                    && destructive::command_invokes_git_subcommand(&command, &["commit", "push"])
                {
                    // Scan the working tree, not only the index, so `git commit -am` cannot
                    // bypass unstaged production changes.
                    let report = run_hook_check(&stdin_buf, path, false);
                    println!(
                        "{}",
                        hooks::format_grok_pretool_response(&stdin_buf, report.as_ref())
                    );
                    return ExitCode::SUCCESS;
                }
            }
            println!("{{}}");
            ExitCode::SUCCESS
        }
    }
}

/// Resolve `[pretool].allow` from `.keenrule.toml` (walking up to repo root), intersecting
/// against `HEAD` inside git repos so uncommitted edits cannot bypass pre-tool guards.
fn effective_pretool_allow(effective_cwd: &Path) -> Vec<String> {
    let cfg = tamper::load_current_config(effective_cwd, None, false).unwrap_or_default();
    if cfg.pretool.allow.is_empty() {
        return Vec::new();
    }
    if git::repo_root(effective_cwd).is_none() {
        return cfg.pretool.allow;
    }
    match tamper::load_base_snapshot(effective_cwd, "HEAD", false, &cfg) {
        Some(base) => tamper::enforcement_config(&base.config, &cfg).pretool.allow,
        None => Vec::new(),
    }
}

fn run_stop_hook(agent: hooks::StopAgent, path: PathBuf) -> ExitCode {
    let mut stdin_buf = String::new();
    let _ = io::stdin().read_to_string(&mut stdin_buf);
    let Some(report) = run_hook_check(&stdin_buf, path, false) else {
        println!("{}", hooks::stop_fail_open_response());
        return ExitCode::SUCCESS;
    };
    println!(
        "{}",
        hooks::format_stop_response(agent, &stdin_buf, &report)
    );
    ExitCode::SUCCESS
}

fn run_hook_check(stdin_json: &str, fallback: PathBuf, staged: bool) -> Option<CheckReport> {
    let target_dir = hooks::hook_scan_root(stdin_json, fallback);
    let root = fs::canonicalize(&target_dir).unwrap_or(target_dir);
    let opts = CheckOptions {
        root,
        base_ref: "HEAD".to_string(),
        staged,
        all: false,
        only: None,
        skip: Vec::new(),
        no_cache: false,
        coverage_file: None,
        min_coverage: 80.0,
    };
    run_with_policy(&opts, None, None, false)
        .ok()
        .map(|outcome| outcome.report)
}

fn upload_report(base_url: &str, report: &CheckReport) -> Result<(), String> {
    use std::io::Write;
    use std::process::Stdio;

    let endpoint = format!("{}/v1/reports", base_url.trim_end_matches('/'));
    let payload = serde_json::to_string(report)
        .map_err(|e| format!("failed to serialize CheckReport for upload: {e}"))?;
    let body_path = std::env::temp_dir().join(format!(
        "keenrule_upload_report_{}.json",
        std::process::id()
    ));
    fs::write(&body_path, &payload)
        .map_err(|e| format!("failed to stage CheckReport upload payload: {e}"))?;

    // Pass Authorization via `curl -K -` stdin and payload via `@file` so keys and large bodies
    // never appear in process argv (`ps aux`) or exceed ARG_MAX.
    let mut child = std::process::Command::new("curl")
        .args([
            "-sS",
            "--fail-with-body",
            "-K",
            "-",
            "-X",
            "POST",
            &endpoint,
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            &format!("@{}", body_path.display()),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            let _ = fs::remove_file(&body_path);
            format!("failed to execute curl for {endpoint}: {e}")
        })?;

    if let Some(mut stdin) = child.stdin.take()
        && let Ok(key) = std::env::var("KEENRULE_API_KEY")
        && !key.trim().is_empty()
    {
        let escaped = key.trim().replace('\\', "\\\\").replace('"', "\\\"");
        let _ = writeln!(stdin, "header = \"Authorization: Bearer {escaped}\"");
    }

    let out = child.wait_with_output().map_err(|e| {
        let _ = fs::remove_file(&body_path);
        format!("failed waiting for curl response from {endpoint}: {e}")
    })?;
    let _ = fs::remove_file(&body_path);

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let body = String::from_utf8_lossy(&out.stdout);
        return Err(format!("POST {endpoint} failed: {err} {body}"));
    }
    Ok(())
}

fn print_human(
    report: &CheckReport,
    dashboard_path: Option<&Path>,
    suppressed_by_baseline: usize,
    fixed_since_baseline: usize,
    expired_waivers: usize,
) {
    let status = if report.passed { "PASS" } else { "FAIL" };
    let langs = if report.languages_detected.is_empty() {
        "none".to_string()
    } else {
        report.languages_detected.join(", ")
    };

    let token_note = if report.tokens_saved_estimate >= 1_000 {
        format!(", ~{}k tokens saved", report.tokens_saved_estimate / 1_000)
    } else {
        String::new()
    };

    println!(
        "keenrule [{status}] scanned {} files ({langs}) in {}ms{token_note} — {} error(s), {} warning(s)",
        report.files_scanned,
        report.elapsed_ms,
        report.summary.errors,
        report.summary.warnings
    );

    if suppressed_by_baseline > 0 || fixed_since_baseline > 0 || expired_waivers > 0 {
        println!(
            "Policy/Baseline: {suppressed_by_baseline} baselined suppressed, {fixed_since_baseline} legacy issue(s) fixed since baseline, {expired_waivers} expired waiver(s)"
        );
    }

    if let Some(p) = dashboard_path {
        println!("Dashboard written to {}", p.display());
    }

    if report.findings.is_empty() {
        return;
    }

    println!();
    for (idx, f) in report.findings.iter().enumerate() {
        let sev = match f.severity {
            Severity::Error => "ERROR",
            Severity::Warning => "WARN ",
        };
        let loc = match f.line {
            Some(line) => format!("{}:{line}", f.file),
            None => f.file.clone(),
        };
        let sym = f
            .symbol
            .as_deref()
            .map(|s| format!(" [{s}]"))
            .unwrap_or_default();

        println!("{}. {sev} {} ({}) {loc}{sym}", idx + 1, f.code, f.check);
        println!("   Problem: {}", f.message);
        println!("   Fix:     {}", f.fix);
        println!();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "keenrule_main_{label}_{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn run_git(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .current_dir(dir)
            .args(args)
            .status()
            .expect("git must be installed");
        assert!(status.success(), "git {args:?} failed");
    }

    #[test]
    fn effective_pretool_allow_blocks_uncommitted_and_unborn_edits_and_walks_monorepo() {
        // Non-git directory honors local `.keenrule.toml` as-is.
        let non_git = TempDir::new("pretool_nongit");
        fs::write(
            non_git.0.join(".keenrule.toml"),
            "[pretool]\nallow = [\"git-force-with-lease\"]\n",
        )
        .unwrap();
        assert_eq!(
            effective_pretool_allow(&non_git.0),
            vec!["git-force-with-lease".to_string()]
        );

        // Unborn git repo (no commits yet) must ignore uncommitted `[pretool].allow`.
        let repo = TempDir::new("pretool_git");
        run_git(&repo.0, &["init", "-q"]);
        run_git(&repo.0, &["config", "user.email", "test@keenrule.dev"]);
        run_git(&repo.0, &["config", "user.name", "Keenrule Test"]);
        fs::write(
            repo.0.join(".keenrule.toml"),
            "[pretool]\nallow = [\"git-force-with-lease\"]\n",
        )
        .unwrap();
        assert!(effective_pretool_allow(&repo.0).is_empty());

        // Once committed, both repo root and monorepo subfolders honor committed allow,
        // while newly added uncommitted entries are stripped.
        run_git(&repo.0, &["add", "-A"]);
        run_git(
            &repo.0,
            &["-c", "commit.gpgsign=false", "commit", "-q", "-m", "base"],
        );
        let sub = repo.0.join("apps/web");
        fs::create_dir_all(&sub).unwrap();
        assert_eq!(
            effective_pretool_allow(&repo.0),
            vec!["git-force-with-lease".to_string()]
        );
        assert_eq!(
            effective_pretool_allow(&sub),
            vec!["git-force-with-lease".to_string()]
        );

        fs::write(
            repo.0.join(".keenrule.toml"),
            "[pretool]\nallow = [\"git-force-with-lease\", \"git-reset-hard\"]\n",
        )
        .unwrap();
        assert_eq!(
            effective_pretool_allow(&repo.0),
            vec!["git-force-with-lease".to_string()]
        );
        assert_eq!(
            effective_pretool_allow(&sub),
            vec!["git-force-with-lease".to_string()]
        );
    }
}
