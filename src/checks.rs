use crate::agent_cfg;
use crate::boundary;
use crate::cache::{self, CachedDecl, CachedFileEntry, CachedTestCase, ScanCache};
use crate::ci_sec;
use crate::config::{self, Config};
use crate::deps;
use crate::exposure;
use crate::coverage;
use crate::diff_size;
use crate::escape;
use crate::git::{self, FileChange, FileStatus};
use crate::lang::{LanguageRegistry, LanguageSpec};
use crate::mocking;
use crate::parse::{self, DeclaredSymbol, TestCase};
use crate::plugins;
use crate::report::{CheckReport, Finding, ReportSummary, Severity};
use crate::analyzers;
use crate::integrity;
use crate::secrets;
use crate::slop;
use crate::special;
use crate::strictness;
use crate::swallow;
use crate::tamper;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Instant;
use walkdir::WalkDir;

#[derive(Debug, Clone)]
pub struct CheckOptions {
    pub root: PathBuf,
    pub base_ref: String,
    pub staged: bool,
    pub all: bool,
    pub only: Option<Vec<String>>,
    pub skip: Vec<String>,
    pub no_cache: bool,
    pub coverage_file: Option<PathBuf>,
    pub min_coverage: f64,
}

struct RepoFile<'a> {
    rel_path: String,
    abs_path: PathBuf,
    lang: &'a LanguageSpec,
    is_test: bool,
}

struct ScopedChange {
    /// Path relative to `opts.root` (forward slashes).
    rel_path: String,
    /// Path relative to `git_root` (for `git show` / `git diff`).
    git_path: String,
    /// Original path relative to `git_root` for renames.
    old_git_path: Option<String>,
    status: FileStatus,
}

struct ScanCtx<'a> {
    opts: &'a CheckOptions,
    cfg: &'a Config,
    git_root: Option<&'a Path>,
    in_git_repo: bool,
    changes: &'a [ScopedChange],
    raw_changes: &'a [FileChange],
    all_repo_files: Option<&'a [String]>,
    repo_files: &'a [RepoFile<'a>],
    registry: &'a LanguageRegistry,
}

const MAX_LOG_SECRET_SCAN_BYTES: usize = 4 * 1024 * 1024;

fn is_streamed_log_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    lower.ends_with(".jsonl") || lower.ends_with(".log")
}

fn resolve_supabase_ctx<'a>(
    root: &Path,
    cached: &'a mut Option<exposure::SupabaseContext>,
    fallback: &'a mut Option<exposure::SupabaseContext>,
    has_sql: bool,
) -> &'a exposure::SupabaseContext {
    if has_sql {
        cached.get_or_insert_with(|| exposure::detect_supabase_context(root))
    } else {
        fallback.insert(exposure::SupabaseContext {
            is_supabase: false,
            exposed_schemas: vec!["public".to_string()],
        })
    }
}

pub fn run_checks(
    opts: &CheckOptions,
    cfg: &Config,
    registry: &LanguageRegistry,
) -> Result<CheckReport, String> {
    let started = Instant::now();

    let current_cfg = cfg;
    let base_snapshot =
        tamper::load_base_snapshot(&opts.root, &opts.base_ref, opts.staged, current_cfg);
    let enforced_cfg = base_snapshot
        .as_ref()
        .map(|snap| tamper::enforcement_config(&snap.config, current_cfg));
    let cfg = enforced_cfg.as_ref().unwrap_or(cfg);
    let registry_owned;
    let registry = if enforced_cfg.is_some() {
        registry_owned = LanguageRegistry::build(cfg)?;
        &registry_owned
    } else {
        registry
    };

    let run_require_tests = check_enabled("require-tests", cfg.checks.require_tests, opts);
    let run_no_removed_tests =
        check_enabled("no-removed-tests", cfg.checks.no_removed_tests, opts);
    let run_require_assertions =
        check_enabled("require-assertions", cfg.checks.require_assertions, opts);
    let run_dead_code = check_enabled("dead-code", cfg.checks.dead_code, opts);
    let run_no_secrets = check_enabled("no-secrets", cfg.checks.no_secrets, opts);
    let run_ci_supply_chain =
        check_enabled("ci-supply-chain", cfg.checks.ci_supply_chain, opts);
    let run_tamper = check_enabled("tamper-detection", cfg.checks.tamper_detection, opts);
    let run_backend_exposure =
        check_enabled("backend-exposure", cfg.checks.backend_exposure, opts);
    let run_agent_config = check_enabled("agent-config", cfg.checks.agent_config, opts);
    let run_dependency_review =
        check_enabled("dependency-review", cfg.checks.dependency_review, opts);
    let run_integrity = check_enabled("test-integrity", cfg.checks.test_integrity, opts);
    let run_settings = check_enabled("test-settings", cfg.checks.test_settings, opts);
    let run_special = check_enabled("test-special-casing", cfg.checks.test_special_casing, opts);
    let run_analyzers = check_enabled("python-analyzers", cfg.checks.python_analyzers, opts);
    let run_silenced = check_enabled("silenced-checks", cfg.checks.silenced_checks, opts);
    let run_type_escape = check_enabled("type-escape", cfg.checks.type_escape, opts);
    let run_swallowed = check_enabled("swallowed-errors", cfg.checks.swallowed_errors, opts);
    let run_over_mocking = check_enabled("over-mocking", cfg.checks.over_mocking, opts);
    let run_diff_size = check_enabled("diff-size", cfg.checks.diff_size, opts);
    let run_strictness = check_enabled(
        "strictness-weakening",
        cfg.checks.strictness_weakening,
        opts,
    );
    let run_unvalidated = check_enabled("unvalidated-parse", cfg.checks.unvalidated_parse, opts);

    let mut checks_run = Vec::new();
    if run_require_tests {
        checks_run.push("require-tests".to_string());
    }
    if run_no_removed_tests {
        checks_run.push("no-removed-tests".to_string());
    }
    if run_require_assertions {
        checks_run.push("require-assertions".to_string());
    }
    if run_dead_code {
        checks_run.push("dead-code".to_string());
    }
    if run_no_secrets {
        checks_run.push("no-secrets".to_string());
    }
    if run_ci_supply_chain {
        checks_run.push("ci-supply-chain".to_string());
    }
    if run_tamper {
        checks_run.push("tamper-detection".to_string());
    }
    if run_backend_exposure {
        checks_run.push("backend-exposure".to_string());
    }
    if run_agent_config {
        checks_run.push("agent-config".to_string());
    }
    if run_dependency_review {
        checks_run.push("dependency-review".to_string());
    }
    if run_integrity {
        checks_run.push("test-integrity".to_string());
    }
    if run_settings {
        checks_run.push("test-settings".to_string());
    }
    if run_special {
        checks_run.push("test-special-casing".to_string());
    }
    if run_analyzers {
        checks_run.push("python-analyzers".to_string());
    }
    if run_silenced {
        checks_run.push("silenced-checks".to_string());
    }
    if run_type_escape {
        checks_run.push("type-escape".to_string());
    }
    if run_swallowed {
        checks_run.push("swallowed-errors".to_string());
    }
    if run_over_mocking {
        checks_run.push("over-mocking".to_string());
    }
    if run_diff_size {
        checks_run.push("diff-size".to_string());
    }
    if run_strictness {
        checks_run.push("strictness-weakening".to_string());
    }
    if run_unvalidated {
        checks_run.push("unvalidated-parse".to_string());
    }

    let default_ignores = config::default_ignore_dirs();
    let git_root = git::repo_root(&opts.root);
    let in_git_repo = git_root.is_some();
    let has_base = git_root
        .as_deref()
        .is_some_and(|gr| git::has_ref(gr, &opts.base_ref));

    // Fetch git file inventory once and reuse across all repo-wide passes.
    let all_repo_files = if in_git_repo {
        git::list_non_ignored_files(&opts.root).map(|files| {
            let mut seen = HashSet::with_capacity(files.len());
            files
                .into_iter()
                .filter(|f| seen.insert(f.clone()))
                .collect::<Vec<_>>()
        })
    } else {
        None
    };

    let repo_files = walk_repo_files(
        &opts.root,
        all_repo_files.as_deref(),
        default_ignores,
        &cfg.ignore,
        registry,
    );

    let mut languages_detected: BTreeSet<String> = repo_files
        .iter()
        .map(|f| f.lang.id.clone())
        .collect();

    let raw_changes = if let Some(ref gr) = git_root {
        git::changed_files(gr, &opts.base_ref, opts.staged)?
    } else {
        Vec::new()
    };
    let changes = if let Some(ref gr) = git_root {
        scope_changes(&opts.root, gr, &raw_changes, default_ignores, &cfg.ignore)
    } else {
        Vec::new()
    };

    for ch in &changes {
        if let Some(lang) = registry.for_path(Path::new(&ch.rel_path)) {
            languages_detected.insert(lang.id.clone());
        }
    }

    let mut findings = Vec::new();

    // 1. KEEN001: require-tests
    if run_require_tests && in_git_repo && let Some(ref gr) = git_root {
        check_require_tests(
            opts,
            gr,
            has_base,
            &changes,
            registry,
            &repo_files,
            &mut findings,
        );
    }

    // 2. KEEN002 & KEEN003: no-removed-tests
    if run_no_removed_tests && has_base && let Some(ref gr) = git_root {
        check_no_removed_tests(opts, gr, &changes, registry, &mut findings);
    }

    let scan_ctx = ScanCtx {
        opts,
        cfg,
        git_root: git_root.as_deref(),
        in_git_repo,
        changes: &changes,
        raw_changes: &raw_changes,
        all_repo_files: all_repo_files.as_deref(),
        repo_files: &repo_files,
        registry,
    };

    // Single-pass incremental disk cache (.keenrule/cache.json) shared across full-repo phases.
    let use_disk_cache = !opts.no_cache && std::env::var_os("KEENRULE_NO_CACHE").is_none();
    let needs_repo_cache = !repo_files.is_empty()
        && (run_dead_code
            || ((opts.all || !in_git_repo) && (run_require_assertions || run_no_secrets)));
    let scan_cache = if needs_repo_cache {
        let cfg_sig = serde_json::to_string(cfg).unwrap_or_default();
        let fp = cache::config_fingerprint(&cfg_sig);
        let cpath = cache::cache_path(&opts.root);
        let mut loaded = if use_disk_cache {
            ScanCache::load(&cpath, fp)
        } else {
            ScanCache::empty(fp)
        };
        let dirty = populate_repo_cache(&opts.root, &repo_files, &mut loaded);
        if use_disk_cache && dirty {
            let _ = loaded.save(&cpath);
        }
        Some(loaded)
    } else {
        None
    };

    // 3. KEEN004 & KEEN005: require-assertions
    if run_require_assertions {
        check_require_assertions(&scan_ctx, has_base, scan_cache.as_ref(), &mut findings);
    }

    // 4. KEEN006: dead-code (parallel repo-wide identifier scan)
    if run_dead_code {
        check_dead_code(&scan_ctx, has_base, scan_cache.as_ref(), &mut findings);
    }

    // 5. KEEN007: no-secrets
    if run_no_secrets {
        check_no_secrets(&scan_ctx, scan_cache.as_ref(), &mut findings);
    }

    // 5b. KEEN011: backend-exposure (public secret env vars, client service-role, RLS, Firebase)
    let mut detected_supabase_ctx: Option<exposure::SupabaseContext> = None;
    let mut cached_added_lines: Option<HashMap<String, BTreeSet<usize>>> = None;
    if run_backend_exposure {
        check_backend_exposure(
            &scan_ctx,
            &mut detected_supabase_ctx,
            &mut cached_added_lines,
            &mut findings,
        );
    }

    // 5c. KEEN012 / KEEN013: diff-aware agent config and dependency review
    if run_agent_config {
        check_agent_config(&scan_ctx, has_base, &mut findings);
    }
    if run_dependency_review {
        check_dependency_review(&scan_ctx, has_base, &mut findings);
    }

    // 6. KEEN008: ci-supply-chain (GitHub Actions, GitLab CI, Dockerfiles, Kubernetes)
    let mut ci_files_scanned = 0usize;
    let mut ci_bytes_scanned = 0u64;
    if run_ci_supply_chain {
        (ci_files_scanned, ci_bytes_scanned) =
            check_ci_supply_chain(&scan_ctx, has_base, &mut findings);
    }

    // 7. KEEN009: diff-coverage (when --coverage <path> is supplied)
    if let Some(ref cov_path) = opts.coverage_file
        && check_enabled("diff-coverage", true, opts)
    {
        checks_run.push("diff-coverage".to_string());
        let cov_map = coverage::parse_coverage_file(cov_path)?;
        findings.extend(coverage::check_diff_coverage(
            &opts.root,
            git_root.as_deref(),
            &opts.base_ref,
            opts.staged,
            &cov_map,
            opts.min_coverage,
        ));
    }

    // 8. KEEN014–KEEN018: Python test integrity, settings, special-casing, analyzers
    if has_base && let Some(ref gr) = git_root {
        if run_integrity || run_settings {
            let mut production_tokens = BTreeSet::new();
            for rf in &repo_files {
                if rf.lang.id == "python"
                    && !rf.is_test
                    && let Ok(src) = fs::read_to_string(&rf.abs_path)
                {
                    production_tokens.extend(integrity::python::production_tokens(&src));
                }
            }
            let packed: Vec<(String, String, Option<String>, bool, bool)> = changes
                .iter()
                .map(|ch| {
                    let is_python = ch.rel_path.ends_with(".py")
                        || integrity::settings::is_settings_path(&ch.rel_path);
                    (
                        ch.rel_path.clone(),
                        ch.git_path.clone(),
                        ch.old_git_path.clone(),
                        matches!(ch.status, FileStatus::Deleted),
                        is_python,
                    )
                })
                .collect();
            let mut extra = integrity::scan_python_integrity(
                &opts.root,
                gr,
                &opts.base_ref,
                opts.staged,
                &packed,
                &production_tokens,
            );
            extra.retain(|f| {
                (run_integrity && f.code == integrity::CODE_INTEGRITY)
                    || (run_settings && f.code == integrity::CODE_SETTINGS)
            });
            findings.extend(extra);
        }
        if run_special {
            let packed: Vec<(String, String, bool)> = changes
                .iter()
                .filter(|ch| !matches!(ch.status, FileStatus::Deleted))
                .map(|ch| {
                    let is_test = registry
                        .for_path(Path::new(&ch.rel_path))
                        .is_some_and(|lang| lang.is_test_file(&ch.rel_path));
                    (ch.rel_path.clone(), ch.git_path.clone(), is_test)
                })
                .collect();
            findings.extend(special::scan_special_casing(
                &opts.root,
                gr,
                &opts.base_ref,
                opts.staged,
                &packed,
                registry,
            ));
        }
        if run_analyzers || run_silenced {
            let changed: Vec<String> = changes.iter().map(|ch| ch.rel_path.clone()).collect();
            let plugin_names: HashSet<String> = cfg
                .plugins
                .iter()
                .map(|p| p.name.to_ascii_lowercase())
                .collect();
            let mut extra = analyzers::scan_python_quality(
                &opts.root,
                gr,
                &opts.base_ref,
                opts.staged,
                &changed,
                &plugin_names,
            );
            extra.retain(|f| {
                (run_analyzers && f.code == analyzers::CODE_ANALYZERS)
                    || (run_silenced && f.code == analyzers::CODE_SILENCED)
            });
            findings.extend(extra);
        }
    }

    // 9. KEEN020–KEEN025: AI-slop checks on newly added lines (or the whole tree with --all).
    if run_type_escape || run_swallowed || run_over_mocking || run_unvalidated || run_strictness {
        let change_rows: Vec<slop::SlopChange> = changes
            .iter()
            .map(|ch| slop::SlopChange {
                rel_path: ch.rel_path.clone(),
                git_path: ch.git_path.clone(),
                status: ch.status.clone(),
            })
            .collect();
        let repo_rows: Vec<slop::SlopRepoFile<'_>> = repo_files
            .iter()
            .map(|rf| slop::SlopRepoFile {
                rel_path: rf.rel_path.clone(),
                lang: rf.lang,
            })
            .collect();
        let slop_added_lines = if !opts.all
            && in_git_repo
            && slop::has_slop_change(&change_rows, registry)
            && let Some(ref gr) = git_root
        {
            Some(
                &*cached_added_lines
                    .get_or_insert_with(|| git::added_line_map(gr, &opts.base_ref, opts.staged)),
            )
        } else {
            None
        };
        let slop_files = slop::collect_slop_files(slop::CollectCtx {
            root: &opts.root,
            git_root: git_root.as_deref(),
            base_ref: &opts.base_ref,
            staged: opts.staged,
            all: opts.all,
            in_git_repo,
            changes: &change_rows,
            repo_files: &repo_rows,
            registry,
            added_line_map: slop_added_lines,
        });
        if run_type_escape {
            findings.extend(escape::scan_files(&slop_files));
        }
        if run_swallowed {
            findings.extend(swallow::scan_files(&slop_files));
        }
        if run_over_mocking {
            findings.extend(mocking::scan_files(&slop_files));
        }
        if run_unvalidated {
            findings.extend(boundary::scan_files(&slop_files));
        }
        if run_strictness {
            for file in &slop_files {
                findings.extend(strictness::scan_csharp_nullable(
                    &file.rel_path,
                    &file.content,
                    file.added_lines.as_ref(),
                ));
            }
        }
    }

    // KEEN024: compiler/type-checker strictness weakenings in config diffs (Python tool config skipped).
    if run_strictness
        && in_git_repo
        && let Some(ref gr) = git_root
    {
        let scoped_changes: Vec<FileChange> = changes
            .iter()
            .map(|ch| FileChange {
                path: ch.git_path.clone(),
                status: ch.status.clone(),
            })
            .collect();
        findings.extend(strictness::scan(
            &opts.root,
            gr,
            &opts.base_ref,
            opts.staged,
            &scoped_changes,
        ));
    }

    // KEEN023: opt-in oversized diff review flag.
    if run_diff_size
        && !opts.all
        && let Some(ref gr) = git_root
    {
        findings.extend(diff_size::scan(
            &opts.root,
            gr,
            &opts.base_ref,
            opts.staged,
            cfg.checks.max_diff_lines,
            &cfg.ignore,
        ));
    }

    // 10. KEEN010: tamper-detection (diff-aware; evaluated against the base revision)
    if run_tamper && let Some(ref snap) = base_snapshot {
        let has_sql = raw_changes
            .iter()
            .any(|ch| !matches!(ch.status, FileStatus::Deleted) && exposure::is_sql_path(&ch.path));
        let mut fallback_sb = None;
        let supabase_ctx = resolve_supabase_ctx(
            &opts.root,
            &mut detected_supabase_ctx,
            &mut fallback_sb,
            has_sql,
        );
        // Compare against the config this scan actually loaded, including `--config`.
        let scan_findings = findings.clone();
        findings.extend(tamper::scan_tamper(
            &opts.root,
            snap,
            current_cfg,
            &raw_changes,
            &scan_findings,
            supabase_ctx,
            &mut cached_added_lines,
        ));
    }

    // 10. External structured plugins (parallel, argv-only; respects --only / --skip plugins)
    if check_enabled("plugins", true, opts) {
        plugins::run_plugins(
            &opts.root,
            &cfg.plugins,
            &languages_detected,
            &mut checks_run,
            &mut findings,
        );
    }

    findings.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.unwrap_or(0).cmp(&b.line.unwrap_or(0)))
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.symbol.cmp(&b.symbol))
    });

    let repo_name = opts
        .root
        .canonicalize()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .or_else(|| {
            opts.root
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| "repo".to_string());

    let repo_bytes: u64 = if let Some(ref sc) = scan_cache {
        repo_files
            .iter()
            .map(|rf| {
                sc.files
                    .get(&rf.rel_path)
                    .map(|e| e.size)
                    .or_else(|| fs::metadata(&rf.abs_path).ok().map(|m| m.len()))
                    .unwrap_or(0)
            })
            .sum()
    } else {
        repo_files
            .iter()
            .filter_map(|rf| fs::metadata(&rf.abs_path).ok().map(|m| m.len()))
            .sum()
    };
    let bytes_scanned = repo_bytes + ci_bytes_scanned;
    // Conservative ~4 bytes per LLM token saved by scanning locally instead of loading all files into an LLM.
    let tokens_saved_estimate = bytes_scanned / 4;

    let report = CheckReport {
        schema_version: "1.0".to_string(),
        tool: "keenrule".to_string(),
        repo_name,
        base_ref: if has_base {
            Some(opts.base_ref.clone())
        } else {
            None
        },
        passed: true,
        elapsed_ms: started.elapsed().as_millis(),
        files_scanned: repo_files.len() + ci_files_scanned,
        bytes_scanned,
        tokens_saved_estimate,
        languages_detected: languages_detected.into_iter().collect(),
        checks_run,
        summary: ReportSummary::default(),
        findings,
    };

    Ok(report.finalize())
}

fn detect_project_root(root: &Path, rel_path: &str) -> String {
    const MARKERS: &[&str] = &[
        "Cargo.toml",
        "package.json",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "pyproject.toml",
        "setup.py",
        "go.mod",
        "composer.json",
        "main.tf",
        "dbt_project.yml",
        "Package.swift",
        "Gemfile",
        ".keenrule.toml",
    ];

    let mut cur = Path::new(rel_path).parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        // Fixture trees often ship their own package.json. Those markers must not
        // isolate tests from the production package they cover. Do not skip real
        // packages merely named `test`, `tests`, or `spec`.
        if is_fixture_marker_dir(dir) {
            cur = dir.parent();
            continue;
        }
        let abs = root.join(dir);
        if MARKERS.iter().any(|m| abs.join(m).exists()) {
            return dir.to_string_lossy().replace('\\', "/");
        }
        cur = dir.parent();
    }
    String::new()
}

fn is_fixture_marker_dir(dir: &Path) -> bool {
    dir.file_name().and_then(|s| s.to_str()).is_some_and(|name| {
        matches!(
            name,
            "__tests__" | "testdata" | "fixture" | "fixtures" | "__mocks__"
        )
    })
}

fn check_require_tests(
    opts: &CheckOptions,
    git_root: &Path,
    has_base: bool,
    changes: &[ScopedChange],
    registry: &LanguageRegistry,
    repo_files: &[RepoFile<'_>],
    findings: &mut Vec<Finding>,
) {
    // Scope test coverage per (monorepo project root, language) so tests in one sub-project
    // never mask untested production code in another sub-project.
    let mut project_langs_with_tests: HashSet<(String, String)> = HashSet::new();
    let mut changed_tests: Vec<(String, String, String)> = Vec::new();
    for ch in changes {
        if matches!(ch.status, FileStatus::Deleted) {
            continue;
        }
        if let Some(lang) = registry.for_path(Path::new(&ch.rel_path))
            && lang.is_test_file(&ch.rel_path)
            && has_substantive_test_diff(opts, git_root, has_base, ch, lang)
        {
            let proj = detect_project_root(&opts.root, &ch.rel_path);
            project_langs_with_tests.insert((proj.clone(), lang.id.clone()));
            if let Some(src) = read_current_file(
                &opts.root,
                Some(git_root),
                opts.staged,
                &ch.rel_path,
                &ch.git_path,
            ) {
                changed_tests.push((proj, ch.rel_path.clone(), src));
            }
        }
    }

    for ch in changes {
        if matches!(ch.status, FileStatus::Deleted) {
            continue;
        }
        let Some(lang) = registry.for_path(Path::new(&ch.rel_path)) else {
            continue;
        };
        if lang.is_test_file(&ch.rel_path) {
            continue;
        }

        let Some(curr_src) = read_current_file(
            &opts.root,
            Some(git_root),
            opts.staged,
            &ch.rel_path,
            &ch.git_path,
        ) else {
            continue;
        };
        if is_generated_source(&ch.rel_path, &curr_src)
            || is_k6_load_script(&ch.rel_path, &curr_src)
            || is_homebrew_manifest(&ch.rel_path, &curr_src)
        {
            continue;
        }

        let base_src = read_base_file(git_root, &opts.base_ref, has_base, ch);
        if !has_added_substantive_code(base_src.as_deref(), &curr_src, lang) {
            continue;
        }

        let proj = detect_project_root(&opts.root, &ch.rel_path);
        if project_langs_with_tests.contains(&(proj.clone(), lang.id.clone())) {
            continue;
        }

        if lang.inline_tests {
            let added = git::added_lines(git_root, &opts.base_ref, opts.staged, &ch.git_path);
            if has_inline_test_update(opts, git_root, has_base, ch, lang, &added) {
                continue;
            }
        }

        if cross_language_or_workspace_covered(
            &opts.root,
            &proj,
            &ch.rel_path,
            &changed_tests,
        ) {
            continue;
        }

        let scope_note = if proj.is_empty() {
            String::new()
        } else {
            format!(" in project '{proj}'")
        };

        findings.push(Finding {
            code: "KEEN001".to_string(),
            check: "require-tests".to_string(),
            severity: Severity::Error,
            language: Some(lang.id.clone()),
            file: ch.rel_path.clone(),
            line: None,
            symbol: None,
            message: format!(
                "Production file '{}' has substantive {} changes with no accompanying test changes{scope_note}.",
                ch.rel_path, lang.display_name
            ),
            fix: format!(
                "Add or update tests{scope_note} covering your changes in '{}'. {}",
                ch.rel_path,
                test_hint_for_lang(lang, project_uses_node_assert(repo_files, &proj))
            ),
            docs_url: None,
        });
    }
}

fn test_hint_for_lang(lang: &LanguageSpec, uses_node_assert: bool) -> String {
    if uses_node_assert && (lang.id == "typescript" || lang.id == "javascript") {
        if lang.id == "typescript" {
            "Add or update a matching `*.test.ts` / `*.spec.ts` file with `node:assert` / `assert.*` assertions.".into()
        } else {
            "Add or update a matching `*.test.js` / `*.spec.js` file with `node:assert` / `assert.*` assertions.".into()
        }
    } else {
        lang.suggested_test_hint.clone()
    }
}

fn project_uses_node_assert(repo_files: &[RepoFile<'_>], proj: &str) -> bool {
    repo_files.iter().any(|rf| {
        if rf.lang.id != "typescript" && rf.lang.id != "javascript" {
            return false;
        }
        if !proj.is_empty() && !rf.rel_path.starts_with(&format!("{proj}/")) && rf.rel_path != proj {
            return false;
        }
        if proj.is_empty() && rf.rel_path.contains('/') {
            // Root package: ignore nested workspace packages that have their own manifest.
            let first = rf.rel_path.split('/').next().unwrap_or("");
            if repo_files.iter().any(|other| other.rel_path == format!("{first}/package.json")) {
                return false;
            }
        }
        fs::read_to_string(&rf.abs_path).ok().is_some_and(|src| {
            src.contains("node:assert")
                || src.contains("from 'assert'")
                || src.contains("from \"assert\"")
                || src.contains("require('assert')")
                || src.contains("require(\"assert\")")
                || src.contains("assert/strict")
        })
    })
}

fn is_k6_load_script(rel_path: &str, content: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    if lower.contains("/k6/")
        || lower.starts_with("k6/")
        || lower.ends_with(".k6.js")
        || lower.ends_with(".k6.ts")
    {
        return true;
    }
    content.contains("from 'k6")
        || content.contains("from \"k6")
        || content.contains("require('k6")
        || content.contains("require(\"k6")
}

fn is_homebrew_manifest(rel_path: &str, content: &str) -> bool {
    let lower = rel_path.replace('\\', "/").to_ascii_lowercase();
    let lower = lower.trim_start_matches("./");
    if !lower.ends_with(".rb") {
        return false;
    }
    let parts: Vec<&str> = lower.split('/').collect();
    // Never treat Ruby code under application/library source trees as Homebrew packaging.
    if parts
        .iter()
        .any(|seg| matches!(*seg, "lib" | "app" | "src"))
    {
        return false;
    }
    let in_homebrew_dir = parts.len() >= 2
        && matches!(parts[parts.len() - 2], "casks" | "formula" | "homebrew");
    if !in_homebrew_dir {
        return false;
    }
    content.lines().any(|line| {
        let t = line.trim();
        ((t.starts_with("cask \"") || t.starts_with("cask '")) && t.contains(" do"))
            || (t.starts_with("class ") && t.contains("< Formula"))
    })
}

fn cross_language_or_workspace_covered(
    root: &Path,
    prod_proj: &str,
    prod_path: &str,
    changed_tests: &[(String, String, String)],
) -> bool {
    let prod_name = Path::new(prod_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(prod_path);
    let prod_stem = Path::new(prod_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(prod_name);
    let prod_pkg = package_name_for_project(root, prod_proj);
    let workspace = detect_workspace_root(root, prod_path);

    for (test_proj, _test_path, src) in changed_tests {
        let same_project = test_proj == prod_proj;
        let sibling = workspace.as_ref().is_some_and(|ws| {
            workspace_root_for_project(root, test_proj).as_ref() == Some(ws)
        });
        if !same_project && !sibling {
            continue;
        }
        if test_mentions_production(src, prod_path, prod_name, prod_stem, prod_pkg.as_deref()) {
            return true;
        }
    }
    false
}

fn test_mentions_production(
    src: &str,
    prod_path: &str,
    prod_name: &str,
    prod_stem: &str,
    prod_pkg: Option<&str>,
) -> bool {
    if src.contains(prod_path) || src.contains(prod_name) {
        return true;
    }
    // Match module specifiers (`./button`, `/button`), not a bare stem inside a title.
    if prod_stem.len() >= 3
        && (src.contains(&format!("/{prod_stem}"))
            || src.contains(&format!("./{prod_stem}"))
            || src.contains(&format!("'{prod_stem}'"))
            || src.contains(&format!("\"{prod_stem}\"")))
    {
        return true;
    }
    if let Some(pkg) = prod_pkg
        && pkg.len() >= 2
        && src.contains(pkg)
    {
        return true;
    }
    false
}

fn package_name_for_project(root: &Path, proj: &str) -> Option<String> {
    let pkg_path = if proj.is_empty() {
        root.join("package.json")
    } else {
        root.join(proj).join("package.json")
    };
    let raw = fs::read_to_string(pkg_path).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    val.get("name")
        .and_then(|n| n.as_str())
        .map(str::to_string)
}

fn detect_workspace_root(root: &Path, rel_path: &str) -> Option<String> {
    let mut cur = Path::new(rel_path).parent();
    while let Some(dir) = cur {
        let abs = if dir.as_os_str().is_empty() {
            root.to_path_buf()
        } else {
            root.join(dir)
        };
        if is_workspace_root(&abs) {
            return Some(dir.to_string_lossy().replace('\\', "/"));
        }
        if dir.as_os_str().is_empty() {
            break;
        }
        cur = dir.parent();
    }
    if is_workspace_root(root) {
        Some(String::new())
    } else {
        None
    }
}

fn workspace_root_for_project(root: &Path, proj: &str) -> Option<String> {
    let probe = if proj.is_empty() {
        "package.json".to_string()
    } else {
        format!("{proj}/package.json")
    };
    detect_workspace_root(root, &probe)
}

fn is_workspace_root(dir: &Path) -> bool {
    if dir.join("pnpm-workspace.yaml").is_file() {
        return true;
    }
    if let Ok(raw) = fs::read_to_string(dir.join("package.json"))
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        && (val.get("workspaces").is_some())
    {
        return true;
    }
    if let Ok(raw) = fs::read_to_string(dir.join("Cargo.toml"))
        && raw.contains("[workspace]")
    {
        return true;
    }
    false
}

fn read_base_file(
    git_root: &Path,
    base_ref: &str,
    has_base: bool,
    ch: &ScopedChange,
) -> Option<String> {
    if !has_base || matches!(ch.status, FileStatus::Added) {
        return None;
    }
    let base_path = ch.old_git_path.as_deref().unwrap_or(&ch.git_path);
    git::file_at_ref(git_root, base_ref, base_path)
}

fn find_triple_quote_end(bytes: &[u8], start: usize, q: u8) -> Option<usize> {
    let mut j = start;
    while j < bytes.len() {
        if bytes[j] == b'\\' && j + 1 < bytes.len() {
            j += 2;
            continue;
        }
        if j + 2 < bytes.len() && bytes[j] == q && bytes[j + 1] == q && bytes[j + 2] == q {
            return Some(j + 3);
        }
        j += 1;
    }
    None
}

// shortcut: Python docstring stripper and substantive-line filter live in checks.rs to avoid editing parse.rs alongside sibling PRs; move to parse.rs once merged.
/// Replaces standalone Python triple-quoted docstring statements (outside `()[]{}` and
/// backslash continuations) with whitespace while preserving newlines, leaving expressions intact.
fn strip_python_docstrings(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = Vec::with_capacity(len);
    let mut i = 0;
    let mut paren_depth: usize = 0;
    let mut at_line_start = true;
    let mut prev_line_continued = false;
    let mut last_non_ws: u8 = 0;

    while i < len {
        let b = bytes[i];
        if b == b'\n' {
            out.push(b'\n');
            prev_line_continued = last_non_ws == b'\\';
            last_non_ws = 0;
            at_line_start = true;
            i += 1;
            continue;
        }
        if at_line_start && (b == b' ' || b == b'\t' || b == b'\r') {
            out.push(b);
            i += 1;
            continue;
        }

        if at_line_start && paren_depth == 0 && !prev_line_continued {
            let q_pos = if matches!(b, b'r' | b'R' | b'u' | b'U') {
                i + 1
            } else {
                i
            };
            if q_pos + 2 < len
                && (bytes[q_pos] == b'"' || bytes[q_pos] == b'\'')
                && bytes[q_pos + 1] == bytes[q_pos]
                && bytes[q_pos + 2] == bytes[q_pos]
                && let Some(end) = find_triple_quote_end(bytes, q_pos + 3, bytes[q_pos])
            {
                let mut k = end;
                while k < len && matches!(bytes[k], b' ' | b'\t' | b'\r') {
                    k += 1;
                }
                if k == len || bytes[k] == b'\n' {
                    for &c in &bytes[i..end] {
                        out.push(if c == b'\n' { b'\n' } else { b' ' });
                    }
                    i = end;
                    at_line_start = false;
                    last_non_ws = 0;
                    continue;
                }
            }
        }

        at_line_start = false;

        // Preserve non-docstring triple-quoted expressions so brackets inside don't shift paren_depth.
        if (b == b'"' || b == b'\'')
            && i + 2 < len
            && bytes[i + 1] == b
            && bytes[i + 2] == b
        {
            let end = find_triple_quote_end(bytes, i + 3, b).unwrap_or(len);
            out.extend_from_slice(&bytes[i..end]);
            i = end;
            last_non_ws = b;
            continue;
        }

        if b == b'"' || b == b'\'' {
            out.push(b);
            i += 1;
            while i < len && bytes[i] != b'\n' {
                if bytes[i] == b'\\' && i + 1 < len {
                    out.extend_from_slice(&bytes[i..i + 2]);
                    i += 2;
                    continue;
                }
                let c = bytes[i];
                out.push(c);
                i += 1;
                if c == b {
                    break;
                }
            }
            last_non_ws = b;
            continue;
        }

        match b {
            b'(' | b'[' | b'{' => paren_depth += 1,
            b')' | b']' | b'}' => paren_depth = paren_depth.saturating_sub(1),
            _ => {}
        }
        if !matches!(b, b' ' | b'\t' | b'\r') {
            last_non_ws = b;
        }
        out.push(b);
        i += 1;
    }

    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

fn substantive_line_counts(src: &str, lang: &LanguageSpec) -> HashMap<String, usize> {
    let mut stripped = parse::strip_comments(src, lang.comment_style);
    if lang.id == "python" {
        stripped = strip_python_docstrings(&stripped);
    }
    let mut counts = HashMap::new();
    for line in stripped.lines() {
        let t = line.trim();
        if t.is_empty()
            || t.starts_with("import ")
            || t.starts_with("from ")
            || t.starts_with("package ")
            || t.starts_with("use ")
            || t.starts_with("using ")
            || t.starts_with("#include")
            || t == "{"
            || t == "}"
        {
            continue;
        }
        *counts.entry(t.to_string()).or_insert(0) += 1;
    }
    counts
}

fn has_added_substantive_code(base_src: Option<&str>, curr_src: &str, lang: &LanguageSpec) -> bool {
    let curr_counts = substantive_line_counts(curr_src, lang);
    if curr_counts.is_empty() {
        return false;
    }
    let Some(base_src) = base_src else {
        return true;
    };
    let base_counts = substantive_line_counts(base_src, lang);
    curr_counts
        .iter()
        .any(|(line, &count)| count > base_counts.get(line).copied().unwrap_or(0))
}

fn non_empty_stripped_lines(src: &str, lang: &LanguageSpec) -> Vec<String> {
    parse::strip_comments(src, lang.comment_style)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

fn has_substantive_test_diff(
    opts: &CheckOptions,
    git_root: &Path,
    has_base: bool,
    ch: &ScopedChange,
    lang: &LanguageSpec,
) -> bool {
    let Some(curr_src) = read_current_file(
        &opts.root,
        Some(git_root),
        opts.staged,
        &ch.rel_path,
        &ch.git_path,
    ) else {
        return false;
    };
    let curr_lines = non_empty_stripped_lines(&curr_src, lang);
    if curr_lines.is_empty() {
        return false;
    }

    if !has_base || matches!(ch.status, FileStatus::Added) {
        return true;
    }

    let base_path = ch.old_git_path.as_deref().unwrap_or(&ch.git_path);
    let Some(base_src) = git::file_at_ref(git_root, &opts.base_ref, base_path) else {
        return true;
    };

    if curr_lines == non_empty_stripped_lines(&base_src, lang) {
        return false;
    }

    parse::extract_tests(&curr_src, lang).len() >= parse::extract_tests(&base_src, lang).len()
}

fn has_inline_test_update(
    opts: &CheckOptions,
    git_root: &Path,
    has_base: bool,
    ch: &ScopedChange,
    lang: &LanguageSpec,
    added: &[String],
) -> bool {
    let Some(curr_src) = read_current_file(&opts.root, Some(git_root), opts.staged, &ch.rel_path, &ch.git_path) else {
        return false;
    };
    let curr_tests = parse::extract_tests(&curr_src, lang);
    if curr_tests.is_empty() {
        return false;
    }

    let base_src = if has_base && !matches!(ch.status, FileStatus::Added) {
        let base_path = ch.old_git_path.as_deref().unwrap_or(&ch.git_path);
        git::file_at_ref(git_root, &opts.base_ref, base_path)
    } else {
        None
    };

    let Some(base_src) = base_src else {
        // Newly added file containing at least one inline test.
        return true;
    };

    let base_tests = parse::extract_tests(&base_src, lang);
    let base_names: HashSet<&str> = base_tests.iter().map(|t| t.name.as_str()).collect();
    if curr_tests.iter().any(|t| !base_names.contains(t.name.as_str())) {
        return true;
    }

    // Also treat substantive edits to existing inline test blocks (e.g. Rust #[cfg(test)] section)
    // as test updates, ignoring blank-line/comment-only edits and shrinking test counts.
    if let (Some(curr_idx), Some(base_idx)) = (curr_src.find("#[cfg(test)]"), base_src.find("#[cfg(test)]"))
        && curr_tests.len() >= base_tests.len()
        && non_empty_stripped_lines(&curr_src[curr_idx..], lang)
            != non_empty_stripped_lines(&base_src[base_idx..], lang)
    {
        return true;
    }

    let stripped_added = parse::strip_comments(&added.join("\n"), lang.comment_style);
    stripped_added.lines().any(|line| {
        let t = line.trim();
        !t.is_empty()
            && (lang.is_test_annotation(t)
                || lang.assertion_matchers.iter().any(|re| re.is_match(t)))
    })
}

struct NamedTest {
    file: String,
    lang_id: String,
    name: String,
    line: usize,
    body: String,
}

fn test_title_still_present(src: &str, name: &str) -> bool {
    if name.len() < 4 {
        return false;
    }
    // Require a call site (`alias('title'`), not a leftover comment that merely
    // quotes the old title after a real deletion.
    src.contains(&format!("('{name}'"))
        || src.contains(&format!("(\"{name}\""))
        || src.contains(&format!("(`{name}`"))
        || src.contains(&format!("( '{name}'"))
        || src.contains(&format!("( \"{name}\""))
}

fn check_no_removed_tests(
    opts: &CheckOptions,
    git_root: &Path,
    changes: &[ScopedChange],
    registry: &LanguageRegistry,
    findings: &mut Vec<Finding>,
) {
    let mut removed: Vec<NamedTest> = Vec::new();
    let mut added_or_renamed_in: Vec<NamedTest> = Vec::new();
    let mut deleted_files: Vec<(String, String, usize)> = Vec::new();

    for ch in changes {
        let Some(lang) = registry.for_path(Path::new(&ch.rel_path)) else {
            continue;
        };
        let is_test_file = lang.is_test_file(&ch.rel_path);
        if !is_test_file && !lang.inline_tests {
            continue;
        }

        match ch.status {
            FileStatus::Deleted => {
                let base_tests = git::file_at_ref(git_root, &opts.base_ref, &ch.git_path)
                    .map(|src| parse::extract_tests(&src, lang))
                    .unwrap_or_default();
                if is_test_file || !base_tests.is_empty() {
                    deleted_files.push((
                        ch.rel_path.clone(),
                        lang.id.clone(),
                        base_tests.len(),
                    ));
                    for bt in base_tests {
                        removed.push(NamedTest {
                            file: ch.rel_path.clone(),
                            lang_id: lang.id.clone(),
                            name: bt.name,
                            line: bt.line,
                            body: bt.body,
                        });
                    }
                }
            }
            FileStatus::Modified | FileStatus::Renamed { .. } | FileStatus::Added => {
                let curr_src = read_current_file(
                    &opts.root,
                    Some(git_root),
                    opts.staged,
                    &ch.rel_path,
                    &ch.git_path,
                );
                let Some(curr_src) = curr_src else {
                    continue;
                };
                let curr_tests = parse::extract_tests(&curr_src, lang);

                if matches!(ch.status, FileStatus::Added) {
                    for ct in curr_tests {
                        added_or_renamed_in.push(NamedTest {
                            file: ch.rel_path.clone(),
                            lang_id: lang.id.clone(),
                            name: ct.name,
                            line: ct.line,
                            body: ct.body,
                        });
                    }
                    continue;
                }

                let base_path = ch.old_git_path.as_deref().unwrap_or(&ch.git_path);
                let Some(base_src) = git::file_at_ref(git_root, &opts.base_ref, base_path) else {
                    continue;
                };

                let base_tests = parse::extract_tests(&base_src, lang);
                let curr_names: HashSet<&str> =
                    curr_tests.iter().map(|t| t.name.as_str()).collect();
                let base_names: HashSet<&str> =
                    base_tests.iter().map(|t| t.name.as_str()).collect();

                for bt in &base_tests {
                    if !curr_names.contains(bt.name.as_str())
                        && !test_title_still_present(&curr_src, &bt.name)
                    {
                        removed.push(NamedTest {
                            file: ch.rel_path.clone(),
                            lang_id: lang.id.clone(),
                            name: bt.name.clone(),
                            line: bt.line,
                            body: bt.body.clone(),
                        });
                    }
                }
                for ct in &curr_tests {
                    if !base_names.contains(ct.name.as_str()) {
                        added_or_renamed_in.push(NamedTest {
                            file: ch.rel_path.clone(),
                            lang_id: lang.id.clone(),
                            name: ct.name.clone(),
                            line: ct.line,
                            body: ct.body.clone(),
                        });
                    }
                }

                let mut base_skipped: HashMap<&str, bool> = HashMap::new();
                for bt in &base_tests {
                    base_skipped
                        .entry(bt.name.as_str())
                        .and_modify(|s| *s = *s || bt.skipped)
                        .or_insert(bt.skipped);
                }

                for ct in &curr_tests {
                    if ct.skipped && !base_skipped.get(ct.name.as_str()).copied().unwrap_or(false) {
                        findings.push(Finding {
                            code: "KEEN003".to_string(),
                            check: "no-removed-tests".to_string(),
                            severity: Severity::Error,
                            language: Some(lang.id.clone()),
                            file: ch.rel_path.clone(),
                            line: Some(ct.line),
                            symbol: Some(ct.name.clone()),
                            message: format!(
                                "Test '{}' at {}:{} was newly marked skipped/disabled/ignored.",
                                ct.name, ch.rel_path, ct.line
                            ),
                            fix: format!(
                                "Remove skip/ignore annotation from test '{}' at {}:{} and make it pass instead of skipping it.",
                                ct.name, ch.rel_path, ct.line
                            ),
                            docs_url: None,
                        });
                    }
                }
            }
        }
    }

    let mut consumed_new = vec![false; added_or_renamed_in.len()];
    let mut unmatched_removed: Vec<&NamedTest> = Vec::new();
    for old in &removed {
        let mut matched = false;
        for (idx, new) in added_or_renamed_in.iter().enumerate() {
            if consumed_new[idx] || new.lang_id != old.lang_id {
                continue;
            }
            if parse::tests_are_rename_equivalent(&old.body, &new.body) {
                consumed_new[idx] = true;
                matched = true;
                break;
            }
        }
        if !matched {
            unmatched_removed.push(old);
        }
    }

    let mut deleted_file_unmatched: HashMap<&str, usize> = HashMap::new();
    for old in unmatched_removed {
        if deleted_files.iter().any(|(f, _, _)| f == &old.file) {
            *deleted_file_unmatched.entry(old.file.as_str()).or_insert(0) += 1;
            continue;
        }
        findings.push(Finding {
            code: "KEEN002".to_string(),
            check: "no-removed-tests".to_string(),
            severity: Severity::Error,
            language: Some(old.lang_id.clone()),
            file: old.file.clone(),
            line: Some(old.line),
            symbol: Some(old.name.clone()),
            message: format!("Test '{}' was removed from '{}'.", old.name, old.file),
            fix: format!(
                "Restore test '{}' in '{}' and make it pass, or explain intentional removal before deleting existing test coverage.",
                old.name, old.file
            ),
            docs_url: None,
        });
    }

    for (file, lang_id, count) in &deleted_files {
        let remaining = deleted_file_unmatched.get(file.as_str()).copied().unwrap_or(0);
        if remaining == 0 && *count > 0 {
            // Every test in the deleted file was matched to a renamed/moved case.
            continue;
        }
        if remaining == 0 && *count == 0 {
            findings.push(Finding {
                code: "KEEN002".to_string(),
                check: "no-removed-tests".to_string(),
                severity: Severity::Error,
                language: Some(lang_id.clone()),
                file: file.clone(),
                line: None,
                symbol: None,
                message: format!("Deleted test file '{file}' containing 0 test(s)."),
                fix: format!(
                    "Restore test file '{file}' (0 test(s)) and fix any failing tests rather than deleting them, or confirm intentional removal with the user."
                ),
                docs_url: None,
            });
            continue;
        }
        findings.push(Finding {
            code: "KEEN002".to_string(),
            check: "no-removed-tests".to_string(),
            severity: Severity::Error,
            language: Some(lang_id.clone()),
            file: file.clone(),
            line: None,
            symbol: None,
            message: format!(
                "Deleted test file '{file}' containing {count} test(s)."
            ),
            fix: format!(
                "Restore test file '{file}' ({count} test(s)) and fix any failing tests rather than deleting them, or confirm intentional removal with the user."
            ),
            docs_url: None,
        });
    }
}

fn populate_repo_cache(root: &Path, repo_files: &[RepoFile<'_>], cache: &mut ScanCache) -> bool {
    let worker_count = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(repo_files.len().max(1));
    let chunk_size = repo_files.len().div_ceil(worker_count).max(1);

    let mut updates: Vec<(String, CachedFileEntry)> = Vec::new();
    {
        let existing: &ScanCache = cache;
        let root_buf = root.to_path_buf();
        thread::scope(|scope| {
            let mut handles = Vec::with_capacity(worker_count);
            for chunk in repo_files.chunks(chunk_size) {
                let root_buf = root_buf.clone();
                handles.push(scope.spawn(move || {
                    let mut local_updates = Vec::new();
                    for rf in chunk {
                        let Some(meta) = ScanCache::file_meta(&rf.abs_path) else {
                            continue;
                        };
                        if existing
                            .get_fresh(&rf.rel_path, &rf.lang.id, meta)
                            .is_some()
                        {
                            continue;
                        }
                        let Ok(content) = fs::read_to_string(&rf.abs_path) else {
                            continue;
                        };
                        let content_hash = cache::fnv1a_64(content.as_bytes());
                        if let Some(hit) =
                            existing.get_by_hash(&rf.rel_path, &rf.lang.id, content_hash)
                        {
                            let mut refreshed = hit.clone();
                            refreshed.mtime_secs = meta.0;
                            refreshed.mtime_nanos = meta.1;
                            refreshed.size = meta.2;
                            local_updates.push((rf.rel_path.clone(), refreshed));
                            continue;
                        }

                        let stripped =
                            parse::strip_for_references_lang(&content, rf.lang);
                        let mut ident_counts = HashMap::new();
                        parse::count_identifiers(&stripped, &mut ident_counts);

                        let is_generated = is_generated_source(&rf.rel_path, &content);
                        let decls = if !rf.is_test && !is_generated {
                            parse::extract_symbols_in(Some(&root_buf), &content, rf.lang, &rf.rel_path)
                                .iter()
                                .map(CachedDecl::from)
                                .collect()
                        } else {
                            Vec::new()
                        };
                        let tests = if rf.is_test || rf.lang.inline_tests {
                            parse::extract_tests(&content, rf.lang)
                                .iter()
                                .map(CachedTestCase::from)
                                .collect()
                        } else {
                            Vec::new()
                        };
                        let secret_findings = secrets::scan_secrets(
                            &rf.rel_path,
                            &content,
                            Some(rf.lang.id.as_str()),
                        );

                        local_updates.push((
                            rf.rel_path.clone(),
                            CachedFileEntry {
                                mtime_secs: meta.0,
                                mtime_nanos: meta.1,
                                size: meta.2,
                                content_hash,
                                lang_id: rf.lang.id.clone(),
                                is_generated,
                                decls,
                                ident_counts,
                                tests,
                                asserting_helpers: Vec::new(),
                                secret_findings,
                            },
                        ));
                    }
                    local_updates
                }));
            }
            for handle in handles {
                if let Ok(local) = handle.join() {
                    updates.extend(local);
                }
            }
        });
    }

    let mut dirty = !updates.is_empty();
    for (rel_path, entry) in updates {
        cache.insert(rel_path, entry);
    }

    let live_paths: HashSet<String> = repo_files.iter().map(|rf| rf.rel_path.clone()).collect();
    let before = cache.files.len();
    cache.prune_missing(&live_paths);
    if cache.files.len() != before {
        dirty = true;
    }

    dirty
}

#[derive(PartialEq, Eq, Hash)]
struct FailureKey {
    name: String,
    tautological_only: bool,
    body: String,
}

type BaseFailureCounts = HashMap<FailureKey, usize>;

fn consume_count<K: Eq + std::hash::Hash>(counts: Option<&mut HashMap<K, usize>>, key: &K) -> bool {
    counts.and_then(|map| map.get_mut(key)).is_some_and(|count| {
        if *count > 0 {
            *count -= 1;
            true
        } else {
            false
        }
    })
}

fn collect_changed_base_asserting_helpers(
    root: &Path,
    git_root: &Path,
    base_ref: &str,
    has_base: bool,
    changes: &[ScopedChange],
    registry: &LanguageRegistry,
) -> Vec<(String, String, Vec<String>)> {
    let sub_prefix = repo_sub_prefix(root, git_root);
    let mut out = Vec::new();
    for ch in changes {
        let Some(lang) = registry.for_path(Path::new(&ch.rel_path)) else {
            continue;
        };
        let old_rel = ch
            .old_git_path
            .as_deref()
            .and_then(|p| strip_sub_prefix(p, sub_prefix.as_deref()));
        let helper_rel = match old_rel.as_deref() {
            Some(old) if is_test_support_file(old, lang.is_test_file(old)) => old,
            _ if is_test_support_file(&ch.rel_path, lang.is_test_file(&ch.rel_path)) => {
                ch.rel_path.as_str()
            }
            _ => continue,
        };
        let Some(base_src) = read_base_file(git_root, base_ref, has_base, ch) else {
            continue;
        };
        let helpers = parse::asserting_helpers(&base_src, lang);
        if !helpers.is_empty() {
            out.push((helper_rel.to_string(), lang.id.clone(), helpers));
        }
    }
    out
}

fn base_assertion_failures(
    git_root: &Path,
    base_ref: &str,
    has_base: bool,
    ch: &ScopedChange,
    lang: &LanguageSpec,
    extra_helpers: &[String],
) -> Option<BaseFailureCounts> {
    let base_src = read_base_file(git_root, base_ref, has_base, ch)?;
    let mut counts = HashMap::new();
    for bt in parse::extract_tests_with_helpers(&base_src, lang, extra_helpers) {
        if !bt.skipped && (!bt.has_assertion || bt.tautological_only) {
            let key = FailureKey {
                name: bt.name,
                tautological_only: bt.tautological_only,
                body: bt.body,
            };
            *counts.entry(key).or_insert(0) += 1;
        }
    }
    Some(counts)
}

fn check_require_assertions(
    ctx: &ScanCtx<'_>,
    has_base: bool,
    scan_cache: Option<&ScanCache>,
    findings: &mut Vec<Finding>,
) {
    let ScanCtx {
        opts,
        git_root,
        in_git_repo,
        changes,
        repo_files,
        registry,
        ..
    } = *ctx;
    let mut targets: Vec<(String, Option<&ScopedChange>, &LanguageSpec)> = Vec::new();

    if opts.all || !in_git_repo {
        for rf in repo_files {
            if rf.is_test || rf.lang.inline_tests {
                targets.push((rf.rel_path.clone(), None, rf.lang));
            }
        }
    } else {
        for ch in changes {
            if matches!(ch.status, FileStatus::Deleted) {
                continue;
            }
            if let Some(lang) = registry.for_path(Path::new(&ch.rel_path))
                && (lang.is_test_file(&ch.rel_path) || lang.inline_tests)
            {
                targets.push((ch.rel_path.clone(), Some(ch), lang));
            }
        }
    }

    let helper_index = collect_repo_asserting_helpers(opts, repo_files, registry);
    let mut base_helper_index: Option<Vec<(String, String, Vec<String>)>> = None;

    for (rel_path, change, lang) in targets {
        let proj = detect_project_root(&opts.root, &rel_path);
        let uses_node_assert = project_uses_node_assert(repo_files, &proj);
        let extra_helpers = helpers_for_file(&helper_index, &opts.root, &rel_path, lang);
        let src = match change {
            Some(ch) => read_current_file(&opts.root, git_root, opts.staged, &rel_path, &ch.git_path),
            None => fs::read_to_string(opts.root.join(&rel_path)).ok(),
        };
        let tests: Vec<TestCase> = if extra_helpers.is_empty()
            && change.is_none()
            && let Some(entry) = scan_cache.and_then(|c| c.files.get(&rel_path))
        {
            entry.tests.iter().map(TestCase::from).collect()
        } else {
            let Some(ref src) = src else {
                continue;
            };
            parse::extract_tests_with_helpers(src, lang, &extra_helpers)
        };

        let mut base_failures: Option<Option<BaseFailureCounts>> = None;

        for test in tests {
            if test.skipped {
                continue;
            }
            if (!test.has_assertion || test.tautological_only)
                && let (Some(gr), Some(ch)) = (git_root, change)
            {
                let key = FailureKey {
                    name: test.name.clone(),
                    tautological_only: test.tautological_only,
                    body: test.body.clone(),
                };
                let base_counts = base_failures.get_or_insert_with(|| {
                    let mut base_helpers = extra_helpers.clone();
                    let changed_helpers = base_helper_index.get_or_insert_with(|| {
                        collect_changed_base_asserting_helpers(
                            &opts.root,
                            gr,
                            &opts.base_ref,
                            has_base,
                            changes,
                            registry,
                        )
                    });
                    for name in helpers_for_file(changed_helpers, &opts.root, &rel_path, lang) {
                        if !base_helpers.iter().any(|h| h == &name) {
                            base_helpers.push(name);
                        }
                    }
                    base_assertion_failures(gr, &opts.base_ref, has_base, ch, lang, &base_helpers)
                });
                if consume_count(base_counts.as_mut(), &key) {
                    continue;
                }
            }
            if !test.has_assertion {
                findings.push(Finding {
                    code: "KEEN004".to_string(),
                    check: "require-assertions".to_string(),
                    severity: Severity::Error,
                    language: Some(lang.id.clone()),
                    file: rel_path.clone(),
                    line: Some(test.line),
                    symbol: Some(test.name.clone()),
                    message: format!(
                        "Test '{}' at {}:{} has no assertions.",
                        test.name, rel_path, test.line
                    ),
                    fix: format!(
                        "Add real assertions to test '{}' at {}:{} verifying expected return values, state, or errors (e.g. {}).",
                        test.name,
                        rel_path,
                        test.line,
                        assertion_examples(&lang.id, uses_node_assert)
                    ),
                    docs_url: None,
                });
            } else if test.tautological_only {
                findings.push(Finding {
                    code: "KEEN005".to_string(),
                    check: "require-assertions".to_string(),
                    severity: Severity::Error,
                    language: Some(lang.id.clone()),
                    file: rel_path.clone(),
                    line: Some(test.line),
                    symbol: Some(test.name.clone()),
                    message: format!(
                        "Test '{}' at {}:{} only contains tautological assertions.",
                        test.name, rel_path, test.line
                    ),
                    fix: format!(
                        "Replace tautological assertions (like `assert True` / `assert!(true)`) in test '{}' at {}:{} with assertions on real behavior or return values (e.g. {}).",
                        test.name,
                        rel_path,
                        test.line,
                        assertion_examples(&lang.id, uses_node_assert)
                    ),
                    docs_url: None,
                });
            }
        }
    }
}

fn base_declared_symbol_counts(
    opts: &CheckOptions,
    git_root: &Path,
    has_base: bool,
    sub_prefix: Option<&str>,
    ch: &ScopedChange,
    lang: &LanguageSpec,
    rel_path: &str,
) -> Option<HashMap<String, usize>> {
    let base_src = read_base_file(git_root, &opts.base_ref, has_base, ch)?;
    let base_path = ch.old_git_path.as_deref().unwrap_or(&ch.git_path);
    let base_rel = strip_sub_prefix(base_path, sub_prefix).unwrap_or_else(|| rel_path.to_string());
    if is_generated_source(&base_rel, &base_src) {
        return None;
    }
    let mut counts = HashMap::new();
    for sym in parse::extract_symbols_in(Some(&opts.root), &base_src, lang, &base_rel) {
        if !sym.is_entrypoint && !sym.is_test && !sym.is_ignored {
            *counts.entry(sym.name).or_insert(0) += 1;
        }
    }
    Some(counts)
}

fn check_dead_code(
    ctx: &ScanCtx<'_>,
    has_base: bool,
    scan_cache: Option<&ScanCache>,
    findings: &mut Vec<Finding>,
) {
    let ScanCtx {
        opts,
        cfg,
        git_root,
        in_git_repo,
        changes,
        repo_files,
        registry,
        ..
    } = *ctx;
    let mut target_rel_paths: HashSet<String> = HashSet::new();
    let mut staged_overrides: HashMap<String, String> = HashMap::new();
    let mut extra_staged_targets: Vec<(String, &LanguageSpec, String)> = Vec::new();

    if opts.all || !in_git_repo {
        for rf in repo_files {
            if !rf.is_test {
                target_rel_paths.insert(rf.rel_path.clone());
            }
        }
    } else {
        let repo_path_set: HashSet<&str> = repo_files.iter().map(|f| f.rel_path.as_str()).collect();
        for ch in changes {
            if matches!(ch.status, FileStatus::Deleted) {
                continue;
            }
            let Some(lang) = registry.for_path(Path::new(&ch.rel_path)) else {
                continue;
            };
            if opts.staged
                && let Some(gr) = git_root
                && let Some(content) = git::file_at_ref(gr, "", &ch.git_path)
            {
                if repo_path_set.contains(ch.rel_path.as_str()) {
                    staged_overrides.insert(ch.rel_path.clone(), content);
                } else if !lang.is_test_file(&ch.rel_path) {
                    extra_staged_targets.push((ch.rel_path.clone(), lang, content));
                }
            }
            if !lang.is_test_file(&ch.rel_path) {
                target_rel_paths.insert(ch.rel_path.clone());
            }
        }
    }

    if target_rel_paths.is_empty() && extra_staged_targets.is_empty() {
        return;
    }

    let mut ident_counts: HashMap<String, usize> = HashMap::new();
    let mut scanned_symbols: Vec<(String, String, Vec<DeclaredSymbol>)> = Vec::new();

    for rf in repo_files {
        if let Some(staged_content) = staged_overrides.get(&rf.rel_path) {
            let stripped = parse::strip_for_references_lang(staged_content, rf.lang);
            parse::count_identifiers(&stripped, &mut ident_counts);
            if target_rel_paths.contains(&rf.rel_path)
                && !is_generated_source(&rf.rel_path, staged_content)
            {
                let syms = parse::extract_symbols_in(Some(&opts.root), staged_content, rf.lang, &rf.rel_path);
                if !syms.is_empty() {
                    scanned_symbols.push((rf.rel_path.clone(), rf.lang.id.clone(), syms));
                }
            }
            continue;
        }

        if let Some(entry) = scan_cache.and_then(|c| c.files.get(&rf.rel_path)) {
            for (ident, &count) in &entry.ident_counts {
                *ident_counts.entry(ident.clone()).or_insert(0) += count;
            }
            if target_rel_paths.contains(&rf.rel_path)
                && !entry.is_generated
                && !entry.decls.is_empty()
            {
                let syms = entry.decls.iter().map(DeclaredSymbol::from).collect();
                scanned_symbols.push((rf.rel_path.clone(), rf.lang.id.clone(), syms));
            }
            continue;
        }

        let Ok(content) = fs::read_to_string(&rf.abs_path) else {
            continue;
        };
        let stripped = parse::strip_for_references_lang(&content, rf.lang);
        parse::count_identifiers(&stripped, &mut ident_counts);
        if target_rel_paths.contains(&rf.rel_path) && !is_generated_source(&rf.rel_path, &content) {
            let syms = parse::extract_symbols_in(Some(&opts.root), &content, rf.lang, &rf.rel_path);
            if !syms.is_empty() {
                scanned_symbols.push((rf.rel_path.clone(), rf.lang.id.clone(), syms));
            }
        }
    }

    for (rel_path, lang, content) in extra_staged_targets {
        let stripped = parse::strip_for_references_lang(&content, lang);
        parse::count_identifiers(&stripped, &mut ident_counts);
        let syms = parse::extract_symbols_in(Some(&opts.root), &content, lang, &rel_path);
        if !syms.is_empty() {
            scanned_symbols.push((rel_path, lang.id.clone(), syms));
        }
    }

    // Count identifier references in doc/template files (.mdx, .vue, .svelte, .astro)
    // so Storybook MDX docs and component templates don't trigger dead-code false positives.
    for doc_path in list_reference_only_files(
        &opts.root,
        ctx.all_repo_files,
        config::default_ignore_dirs(),
        &cfg.ignore,
    ) {
        if let Ok(content) = fs::read_to_string(&doc_path) {
            parse::count_identifiers(&content, &mut ident_counts);
        }
    }

    let mut decl_counts: HashMap<String, usize> = HashMap::new();
    let mut counted_files: HashSet<&str> = HashSet::new();
    for (rel_path, _, syms) in &scanned_symbols {
        counted_files.insert(rel_path.as_str());
        for sym in syms {
            *decl_counts.entry(sym.name.clone()).or_insert(0) += 1;
        }
    }
    // Include declarations from unchanged cached files so duplicate unused symbol names
    // in diff mode don't mask each other via `total_occurrences <= decl_count`.
    if let Some(sc) = scan_cache {
        for (rel_path, entry) in &sc.files {
            if counted_files.contains(rel_path.as_str()) || entry.is_generated {
                continue;
            }
            for sym in &entry.decls {
                *decl_counts.entry(sym.name.clone()).or_insert(0) += 1;
            }
        }
    }

    let changed_by_rel: HashMap<&str, &ScopedChange> = if !opts.all && in_git_repo && has_base {
        changes
            .iter()
            .filter(|ch| !matches!(ch.status, FileStatus::Deleted))
            .map(|ch| (ch.rel_path.as_str(), ch))
            .collect()
    } else {
        HashMap::new()
    };
    let sub_prefix = if !changed_by_rel.is_empty() {
        git_root.and_then(|gr| repo_sub_prefix(&opts.root, gr))
    } else {
        None
    };

    for (rel_path, lang_id, syms) in scanned_symbols {
        let mut base_sym_counts: Option<Option<HashMap<String, usize>>> = None;
        for sym in syms {
            if sym.is_entrypoint || sym.is_test || sym.is_ignored {
                continue;
            }
            let total_occurrences = ident_counts.get(&sym.name).copied().unwrap_or(0);
            let decl_count = decl_counts.get(&sym.name).copied().unwrap_or(1);
            if total_occurrences <= decl_count {
                if let (Some(gr), Some(ch), Some(lang)) = (
                    git_root,
                    changed_by_rel.get(rel_path.as_str()).copied(),
                    registry.for_path(Path::new(&rel_path)),
                ) {
                    let base_counts = base_sym_counts.get_or_insert_with(|| {
                        base_declared_symbol_counts(
                            opts,
                            gr,
                            has_base,
                            sub_prefix.as_deref(),
                            ch,
                            lang,
                            &rel_path,
                        )
                    });
                    if consume_count(base_counts.as_mut(), &sym.name) {
                        continue;
                    }
                }
                findings.push(Finding {
                    code: "KEEN006".to_string(),
                    check: "dead-code".to_string(),
                    severity: Severity::Error,
                    language: Some(lang_id.clone()),
                    file: rel_path.clone(),
                    line: Some(sym.line),
                    symbol: Some(sym.name.clone()),
                    message: format!(
                        "Symbol '{}' at {}:{} appears to be dead code (0 references found).",
                        sym.name, rel_path, sym.line
                    ),
                    fix: dead_code_fix(&sym.name),
                    docs_url: None,
                });
            }
        }
    }
}

pub(crate) fn dead_code_fix(symbol: &str) -> String {
    format!(
        "Delete unused symbol '{symbol}' or wire it into production code (0 references found). Only for genuinely dynamic framework entrypoints, mark it with `keenrule:ignore` or register its annotation/name in `.keenrule.toml` in a separate reviewed PR (not in-PR, as diff scans enforce base-branch `.keenrule.toml`)."
    )
}

fn check_no_secrets(
    ctx: &ScanCtx<'_>,
    scan_cache: Option<&ScanCache>,
    findings: &mut Vec<Finding>,
) {
    let ScanCtx {
        opts,
        git_root,
        in_git_repo,
        changes,
        repo_files,
        registry,
        ..
    } = *ctx;
    if opts.all || !in_git_repo {
        let mut scanned_paths: HashSet<&str> = HashSet::with_capacity(repo_files.len());
        for rf in repo_files {
            scanned_paths.insert(rf.rel_path.as_str());
            if let Some(entry) = scan_cache.and_then(|c| c.files.get(&rf.rel_path)) {
                findings.extend(entry.secret_findings.iter().cloned());
            } else if let Ok(content) = fs::read_to_string(&rf.abs_path) {
                findings.extend(secrets::scan_secrets(
                    &rf.rel_path,
                    &content,
                    Some(rf.lang.id.as_str()),
                ));
            }
        }
        // Also scan non-code config/env/container files so `--all` matches diff-mode secret coverage.
        for (rel_path, abs_path) in list_extra_secret_files(
            &opts.root,
            ctx.all_repo_files,
            config::default_ignore_dirs(),
            &ctx.cfg.ignore,
        ) {
            if scanned_paths.contains(rel_path.as_str()) {
                continue;
            }
            if is_streamed_log_path(&rel_path) {
                if let Ok(found) = secrets::scan_secrets_bounded(
                    &rel_path,
                    &abs_path,
                    None,
                    MAX_LOG_SECRET_SCAN_BYTES,
                ) {
                    findings.extend(found);
                }
            } else if let Ok(content) = fs::read_to_string(&abs_path) {
                findings.extend(secrets::scan_secrets(&rel_path, &content, None));
            } else if secrets::is_terraform_state_path(&rel_path) {
                findings.extend(secrets::scan_secrets(&rel_path, "", None));
            }
        }
        return;
    }

    let extra = collect_extra_agent_changes(ctx, secrets::is_agent_secret_path, false);
    for ch in changes.iter().chain(extra.iter()) {
        if matches!(ch.status, FileStatus::Deleted) {
            continue;
        }
        let lang_id = registry.for_path(Path::new(&ch.rel_path)).map(|l| l.id.as_str());
        if !opts.staged && is_streamed_log_path(&ch.rel_path) {
            let abs = opts.root.join(&ch.rel_path);
            if let Ok(found) = secrets::scan_secrets_bounded(
                &ch.rel_path,
                &abs,
                lang_id,
                MAX_LOG_SECRET_SCAN_BYTES,
            ) {
                findings.extend(found);
            }
            continue;
        }
        let Some(content) =
            read_current_file(&opts.root, git_root, opts.staged, &ch.rel_path, &ch.git_path)
        else {
            if secrets::is_terraform_state_path(&ch.rel_path)
                && (opts.staged || opts.root.join(&ch.rel_path).is_file())
            {
                findings.extend(secrets::scan_secrets(&ch.rel_path, "", lang_id));
            }
            continue;
        };
        let revealed = if let Some(gr) = git_root {
            let old = git::file_at_ref(
                gr,
                &opts.base_ref,
                ch.old_git_path.as_deref().unwrap_or(&ch.git_path),
            )
            .unwrap_or_default();
            tamper::reveal_new_suppressions(&old, &content)
        } else {
            content
        };
        findings.extend(secrets::scan_secrets(&ch.rel_path, &revealed, lang_id));
    }
}

/// Collect git changes in default-ignored agent paths (e.g. `.claude/`, `.vscode/`),
/// mirroring `scope_changes` (strip `sub_prefix`, respect `user_ignores`, preserve renames, dedup).
/// When `include_removed_or_renamed` is true, deletions and renames away from matching non-ignored
/// paths are also preserved even when the rename destination is ignored or outside `root`.
fn collect_extra_agent_changes(
    ctx: &ScanCtx<'_>,
    pred: impl Fn(&str) -> bool,
    include_removed_or_renamed: bool,
) -> Vec<ScopedChange> {
    let Some(git_root) = ctx.git_root else {
        return Vec::new();
    };
    let sub_prefix = repo_sub_prefix(&ctx.opts.root, git_root);
    let mut seen: HashSet<String> = ctx.changes.iter().map(|c| c.git_path.clone()).collect();
    let mut synthesized_deletions: HashSet<String> = HashSet::new();
    let mut out = Vec::new();

    for ch in ctx.raw_changes {
        let git_path = ch.path.replace('\\', "/");
        let old_git_path = match &ch.status {
            FileStatus::Renamed { old_path } => Some(old_path.replace('\\', "/")),
            _ => None,
        };
        let old_rel = old_git_path
            .as_deref()
            .and_then(|p| strip_sub_prefix(p, sub_prefix.as_deref()));

        if let Some(rel_path) = strip_sub_prefix(&git_path, sub_prefix.as_deref())
            && !is_ignored(&rel_path, &[], &ctx.cfg.ignore)
        {
            if !include_removed_or_renamed && matches!(ch.status, FileStatus::Deleted) {
                continue;
            }
            let dest_matches = pred(&rel_path);
            let old_matches = include_removed_or_renamed
                && old_rel
                    .as_deref()
                    .is_some_and(|o| !is_ignored(o, &[], &ctx.cfg.ignore) && pred(o));
            if (dest_matches || old_matches) && seen.insert(git_path.clone()) {
                out.push(ScopedChange {
                    rel_path,
                    git_path,
                    old_git_path,
                    status: ch.status.clone(),
                });
            }
            continue;
        }

        // Destination is ignored or outside `root`; if an unignored matching agent config was
        // renamed away, synthesize a deletion for the old path without blocking a newly created
        // untracked file at the same path from being collected separately.
        if include_removed_or_renamed
            && let (Some(old_git), Some(old_rel)) = (old_git_path, old_rel)
            && !is_ignored(&old_rel, &[], &ctx.cfg.ignore)
            && pred(&old_rel)
            && synthesized_deletions.insert(old_git.clone())
        {
            out.push(ScopedChange {
                rel_path: old_rel,
                git_path: old_git,
                old_git_path: None,
                status: FileStatus::Deleted,
            });
        }
    }

    out
}

fn check_backend_exposure(
    ctx: &ScanCtx<'_>,
    detected_supabase_ctx: &mut Option<exposure::SupabaseContext>,
    cached_added_lines: &mut Option<HashMap<String, BTreeSet<usize>>>,
    findings: &mut Vec<Finding>,
) {
    let ScanCtx {
        opts,
        git_root,
        in_git_repo,
        changes,
        ..
    } = *ctx;

    if opts.all || !in_git_repo {
        let files = list_matching_repo_files(
            &opts.root,
            ctx.all_repo_files,
            config::default_ignore_dirs(),
            &ctx.cfg.ignore,
            exposure::is_exposure_scan_path,
        );
        if files.is_empty() {
            return;
        }
        let has_sql = files.iter().any(|(rel, _)| exposure::is_sql_path(rel));
        let mut fallback_sb = None;
        let supabase_ctx = resolve_supabase_ctx(
            &opts.root,
            detected_supabase_ctx,
            &mut fallback_sb,
            has_sql,
        );

        if files.len() > 32 {
            let worker_count = thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
                .min(files.len());
            let chunk_size = files.len().div_ceil(worker_count).max(1);
            thread::scope(|scope| {
                let mut handles = Vec::with_capacity(worker_count);
                for chunk in files.chunks(chunk_size) {
                    handles.push(scope.spawn(move || {
                        let mut local = Vec::new();
                        for (rel_path, abs_path) in chunk {
                            if let Ok(content) = fs::read_to_string(abs_path) {
                                local.extend(exposure::scan_exposure_with_schemas(
                                    rel_path,
                                    &content,
                                    supabase_ctx.is_supabase,
                                    &supabase_ctx.exposed_schemas,
                                ));
                            }
                        }
                        local
                    }));
                }
                for handle in handles {
                    if let Ok(local) = handle.join() {
                        findings.extend(local);
                    }
                }
            });
        } else {
            for (rel_path, abs_path) in &files {
                if let Ok(content) = fs::read_to_string(abs_path) {
                    findings.extend(exposure::scan_exposure_with_schemas(
                        rel_path,
                        &content,
                        supabase_ctx.is_supabase,
                        &supabase_ctx.exposed_schemas,
                    ));
                }
            }
        }
        return;
    }

    let candidates: Vec<&ScopedChange> = changes
        .iter()
        .filter(|ch| {
            !matches!(ch.status, FileStatus::Deleted)
                && exposure::is_exposure_scan_path(&ch.rel_path)
        })
        .collect();
    if candidates.is_empty() {
        return;
    }
    let has_sql = candidates.iter().any(|ch| exposure::is_sql_path(&ch.rel_path));
    let mut fallback_sb = None;
    let supabase_ctx = resolve_supabase_ctx(
        &opts.root,
        detected_supabase_ctx,
        &mut fallback_sb,
        has_sql,
    );

    let has_modified_migration = candidates.iter().any(|ch| {
        !matches!(ch.status, FileStatus::Added)
            && exposure::is_sql_migration_path(&ch.rel_path)
            && ch
                .old_git_path
                .as_deref()
                .is_none_or(exposure::is_sql_migration_path)
    });
    let added_map = if has_modified_migration
        && let Some(gr) = git_root
    {
        Some(
            &*cached_added_lines
                .get_or_insert_with(|| git::added_line_map(gr, &opts.base_ref, opts.staged)),
        )
    } else {
        None
    };
    let empty_added = BTreeSet::new();

    for ch in candidates {
        let Some(content) =
            read_current_file(&opts.root, git_root, opts.staged, &ch.rel_path, &ch.git_path)
        else {
            continue;
        };
        let old = if let Some(gr) = git_root {
            git::file_at_ref(
                gr,
                &opts.base_ref,
                ch.old_git_path.as_deref().unwrap_or(&ch.git_path),
            )
            .unwrap_or_default()
        } else {
            String::new()
        };
        let revealed = if git_root.is_some() {
            tamper::reveal_new_suppressions(&old, &content)
        } else {
            content
        };
        findings.extend(exposure::scan_exposure_with_schemas(
            &ch.rel_path,
            &revealed,
            supabase_ctx.is_supabase,
            &supabase_ctx.exposed_schemas,
        ));
        if exposure::is_sql_migration_path(&ch.rel_path) {
            let newly_introduced = matches!(ch.status, FileStatus::Added)
                || ch
                    .old_git_path
                    .as_deref()
                    .is_some_and(|old_path| !exposure::is_sql_migration_path(old_path));
            if newly_introduced {
                findings.extend(exposure::scan_destructive_sql_migrations_diff(
                    &ch.rel_path,
                    None,
                    &revealed,
                    None,
                ));
            } else {
                let added_lines = added_map
                    .as_ref()
                    .and_then(|m| m.get(&ch.git_path).or_else(|| m.get(&ch.rel_path)))
                    .unwrap_or(&empty_added);
                findings.extend(exposure::scan_destructive_sql_migrations_diff(
                    &ch.rel_path,
                    Some(&old),
                    &revealed,
                    Some(added_lines),
                ));
            }
        }
    }
}

fn check_agent_config(ctx: &ScanCtx<'_>, has_base: bool, findings: &mut Vec<Finding>) {
    let ScanCtx {
        opts,
        git_root,
        changes,
        ..
    } = *ctx;
    let sub_prefix = git_root.and_then(|gr| repo_sub_prefix(&opts.root, gr));
    let extra = collect_extra_agent_changes(ctx, agent_cfg::is_agent_config_path, true);
    for ch in changes.iter().chain(extra.iter()) {
        // Any rename away from an agent config path (`old != new`) removes that old config
        // (even if the destination is another agent config or skill file). Diff the old path
        // against empty and treat the destination as newly added.
        if let Some(old_git) = ch.old_git_path.as_deref()
            && old_git != ch.git_path
        {
            if has_base
                && let Some(gr) = git_root
                && let Some(old_rel) = strip_sub_prefix(old_git, sub_prefix.as_deref())
                && !is_ignored(&old_rel, &[], &ctx.cfg.ignore)
                && agent_cfg::is_agent_config_path(&old_rel)
                && let Some(old) = git::file_at_ref(gr, &opts.base_ref, old_git)
            {
                findings.extend(agent_cfg::scan_agent_config_diff(&old_rel, &old, ""));
            }
            if agent_cfg::is_agent_config_path(&ch.rel_path)
                && let Some(curr) =
                    read_current_file(&opts.root, git_root, opts.staged, &ch.rel_path, &ch.git_path)
            {
                findings.extend(agent_cfg::scan_agent_config_diff(&ch.rel_path, "", &curr));
            }
            continue;
        }
        if !agent_cfg::is_agent_config_path(&ch.rel_path) {
            continue;
        }
        let old = if !matches!(ch.status, FileStatus::Added)
            && has_base
            && let Some(gr) = git_root
        {
            git::file_at_ref(gr, &opts.base_ref, &ch.git_path).unwrap_or_default()
        } else {
            String::new()
        };
        let curr = if matches!(ch.status, FileStatus::Deleted) {
            if old.is_empty() {
                continue;
            }
            String::new()
        } else {
            let Some(c) =
                read_current_file(&opts.root, git_root, opts.staged, &ch.rel_path, &ch.git_path)
            else {
                continue;
            };
            c
        };
        findings.extend(agent_cfg::scan_agent_config_diff(&ch.rel_path, &old, &curr));
    }
}

fn check_dependency_review(ctx: &ScanCtx<'_>, has_base: bool, findings: &mut Vec<Finding>) {
    let ScanCtx {
        opts,
        git_root,
        in_git_repo,
        changes,
        ..
    } = *ctx;

    if opts.all || !in_git_repo {
        for (rel_path, abs_path) in list_matching_repo_files(
            &opts.root,
            ctx.all_repo_files,
            config::default_ignore_dirs(),
            &ctx.cfg.ignore,
            deps::is_manifest_path,
        ) {
            if let Ok(content) = fs::read_to_string(&abs_path) {
                findings.extend(deps::scan_dependency_diff(&rel_path, "", &content));
            }
        }
        return;
    }

    for ch in changes {
        if matches!(ch.status, FileStatus::Deleted) || !deps::is_manifest_path(&ch.rel_path) {
            continue;
        }
        let Some(curr) =
            read_current_file(&opts.root, git_root, opts.staged, &ch.rel_path, &ch.git_path)
        else {
            continue;
        };
        let old = if has_base && let Some(gr) = git_root {
            git::file_at_ref(
                gr,
                &opts.base_ref,
                ch.old_git_path.as_deref().unwrap_or(&ch.git_path),
            )
            .unwrap_or_default()
        } else {
            String::new()
        };
        findings.extend(deps::scan_dependency_diff(&ch.rel_path, &old, &curr));
    }
}

fn check_ci_supply_chain(
    ctx: &ScanCtx<'_>,
    has_base: bool,
    findings: &mut Vec<Finding>,
) -> (usize, u64) {
    let ScanCtx {
        opts,
        cfg,
        git_root,
        in_git_repo,
        changes,
        ..
    } = *ctx;

    let mut files_count = 0usize;
    let mut bytes_count = 0u64;

    if opts.all || !in_git_repo {
        for (rel_path, abs_path) in list_matching_repo_files(
            &opts.root,
            ctx.all_repo_files,
            config::default_ignore_dirs(),
            &cfg.ignore,
            ci_sec::is_ci_or_container_path,
        ) {
            if let Ok(content) = fs::read_to_string(&abs_path) {
                files_count += 1;
                bytes_count += content.len() as u64;
                findings.extend(ci_sec::scan_ci_and_containers(&rel_path, &content));
            }
        }
        return (files_count, bytes_count);
    }

    for ch in changes {
        if matches!(ch.status, FileStatus::Deleted) || !ci_sec::is_ci_or_container_path(&ch.rel_path) {
            continue;
        }
        let Some(curr_content) =
            read_current_file(&opts.root, git_root, opts.staged, &ch.rel_path, &ch.git_path)
        else {
            continue;
        };
        files_count += 1;
        bytes_count += curr_content.len() as u64;
        let old_content = if has_base && let Some(gr) = git_root {
            git::file_at_ref(
                gr,
                &opts.base_ref,
                ch.old_git_path.as_deref().unwrap_or(&ch.git_path),
            )
        } else {
            None
        };
        let revealed =
            tamper::reveal_new_suppressions(old_content.as_deref().unwrap_or(""), &curr_content);
        findings.extend(ci_sec::scan_ci_and_containers(&ch.rel_path, &revealed));

        if has_base
            && matches!(ch.status, FileStatus::Modified | FileStatus::Renamed { .. })
            && let Some(old_content) = old_content.as_deref()
        {
            findings.extend(ci_sec::scan_ci_diff(
                &ch.rel_path,
                old_content,
                &curr_content,
            ));
        }
    }

    (files_count, bytes_count)
}

fn list_extra_secret_files(
    root: &Path,
    all_repo_files: Option<&[String]>,
    default_ignores: &[&str],
    user_ignores: &[String],
) -> Vec<(String, PathBuf)> {
    const SECRET_EXTS: &[&str] = &[
        "env", "yml", "yaml", "json", "toml", "tfvars", "ini", "conf", "properties", "cfg",
    ];
    let is_secret_bearing = |rel: &str| {
        if secrets::is_agent_secret_path(rel) || secrets::is_terraform_state_path(rel) {
            return true;
        }
        let base = rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase();
        if base == ".env"
            || base.starts_with(".env.")
            || base == "dockerfile"
            || base.starts_with("dockerfile.")
            || base.ends_with(".dockerfile")
        {
            return true;
        }
        Path::new(&base)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| SECRET_EXTS.contains(&ext))
    };

    if let Some(git_files) = all_repo_files {
        return git_files
            .iter()
            .filter(|rel| {
                !is_ignored(rel, &[], user_ignores)
                    && (secrets::is_agent_secret_path(rel)
                        || !is_ignored(rel, default_ignores, &[]))
            })
            .filter(|rel| is_secret_bearing(rel))
            .filter_map(|rel| {
                let abs = root.join(rel);
                abs.is_file().then_some((rel.clone(), abs))
            })
            .collect();
    }

    let mut out = Vec::new();
    let walker = WalkDir::new(root).into_iter().filter_entry(|entry| {
        if entry.depth() == 0 {
            return true;
        }
        let Ok(rel) = entry.path().strip_prefix(root) else {
            return false;
        };
        let rel_str = normalize_rel(rel);
        if is_ignored(&rel_str, &[], user_ignores) {
            return false;
        }
        secrets::is_agent_secret_path(&rel_str)
            || !is_ignored(&rel_str, default_ignores, &[])
            || rel_str.split('/').any(|seg| {
                matches!(
                    seg,
                    ".cursor"
                        | ".claude"
                        | ".codex"
                        | ".gemini"
                        | ".grok"
                        | ".agents"
                        | ".vscode"
                )
            })
    });
    for entry in walker.flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(root) else {
            continue;
        };
        let rel_path = normalize_rel(rel);
        if !is_ignored(&rel_path, &[], user_ignores)
            && is_secret_bearing(&rel_path)
            && (secrets::is_agent_secret_path(&rel_path)
                || !is_ignored(&rel_path, default_ignores, &[]))
        {
            out.push((rel_path, entry.into_path()));
        }
    }
    out
}

fn list_matching_repo_files(
    root: &Path,
    all_repo_files: Option<&[String]>,
    default_ignores: &[&str],
    user_ignores: &[String],
    pred: impl Fn(&str) -> bool,
) -> Vec<(String, PathBuf)> {
    if let Some(git_files) = all_repo_files {
        return git_files
            .iter()
            .filter(|rel| !is_ignored(rel, default_ignores, user_ignores))
            .filter(|rel| pred(rel))
            .filter_map(|rel| {
                let abs = root.join(rel);
                abs.is_file().then_some((rel.clone(), abs))
            })
            .collect();
    }

    let mut out = Vec::new();
    let walker = WalkDir::new(root).into_iter().filter_entry(|entry| {
        if entry.depth() == 0 {
            return true;
        }
        let Ok(rel) = entry.path().strip_prefix(root) else {
            return false;
        };
        !is_ignored(&normalize_rel(rel), default_ignores, user_ignores)
    });
    for entry in walker.flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(root) else {
            continue;
        };
        let rel_path = normalize_rel(rel);
        if pred(&rel_path) {
            out.push((rel_path, entry.into_path()));
        }
    }
    out
}

fn check_enabled(name: &str, cfg_enabled: bool, opts: &CheckOptions) -> bool {
    let norm = |s: &str| s.trim().to_ascii_lowercase().replace('_', "-");
    if opts.skip.iter().any(|s| norm(s) == name) {
        return false;
    }
    if let Some(ref only) = opts.only {
        return only.iter().any(|s| norm(s) == name);
    }
    cfg_enabled
}

fn is_generated_source(rel_path: &str, content: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    if lower.ends_with(".pb.go")
        || lower.ends_with("_gen.go")
        || lower.ends_with(".gen.go")
        || lower.ends_with("_string.go")
        || lower.ends_with(".generated.ts")
        || lower.ends_with(".gen.ts")
        || lower.ends_with("_pb2.py")
        || lower.ends_with(".g.cs")
        || lower.ends_with(".designer.cs")
        || lower.ends_with("capacitor.build.gradle")
        || lower.ends_with("capacitor.settings.gradle")
        || (lower.ends_with("package.swift")
            && (lower.contains("/capapp-spm/")
                || lower.contains("/capacitor")
                || content.to_ascii_lowercase().contains("generated by capacitor")))
    {
        return true;
    }
    content.lines().take(12).any(|line| {
        let l = line.to_ascii_lowercase();
        ((l.contains("code generated")
            || l.contains("auto-generated")
            || l.contains("autogenerated")
            || l.contains("generated by capacitor")
            || l.contains("do not modify"))
            && (l.contains("do not edit") || l.contains("generated by")))
            || l.contains("generated by capacitor")
    })
}

fn list_reference_only_files(
    root: &Path,
    all_repo_files: Option<&[String]>,
    default_ignores: &[&str],
    user_ignores: &[String],
) -> Vec<PathBuf> {
    const REF_EXTS: &[&str] = &["mdx", "rst", "vue", "svelte", "astro", "tftpl", "tfvars"];
    list_matching_repo_files(root, all_repo_files, default_ignores, user_ignores, |rel| {
        Path::new(rel)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| REF_EXTS.iter().any(|&r| ext.eq_ignore_ascii_case(r)))
    })
    .into_iter()
    .map(|(_, abs)| abs)
    .collect()
}

fn walk_repo_files<'a>(
    root: &Path,
    all_repo_files: Option<&[String]>,
    default_ignores: &[&str],
    user_ignores: &[String],
    registry: &'a LanguageRegistry,
) -> Vec<RepoFile<'a>> {
    let mut files = Vec::new();

    // Fast path inside git repos: reuse the single `git ls-files` inventory.
    if let Some(git_files) = all_repo_files {
        for rel_path in git_files {
            if is_ignored(rel_path, default_ignores, user_ignores) {
                continue;
            }
            let Some(lang) = registry.for_path(Path::new(rel_path)) else {
                continue;
            };
            let abs_path = root.join(rel_path);
            if !abs_path.is_file() {
                continue;
            }
            let is_test = lang.is_test_file(rel_path);
            files.push(RepoFile {
                rel_path: rel_path.clone(),
                abs_path,
                lang,
                is_test,
            });
        }
        return files;
    }

    let walker = WalkDir::new(root).into_iter().filter_entry(|entry| {
        if entry.depth() == 0 {
            return true;
        }
        let Ok(rel) = entry.path().strip_prefix(root) else {
            return false;
        };
        let rel_str = normalize_rel(rel);
        !is_ignored(&rel_str, default_ignores, user_ignores)
    });

    for entry in walker.flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(root) else {
            continue;
        };
        let rel_path = normalize_rel(rel);
        if let Some(lang) = registry.for_path(Path::new(&rel_path)) {
            let is_test = lang.is_test_file(&rel_path);
            files.push(RepoFile {
                rel_path,
                abs_path: entry.into_path(),
                lang,
                is_test,
            });
        }
    }

    files
}

fn repo_sub_prefix(root: &Path, git_root: &Path) -> Option<String> {
    root.canonicalize()
        .ok()
        .zip(git_root.canonicalize().ok())
        .and_then(|(r, g)| r.strip_prefix(&g).ok().map(normalize_rel))
        .filter(|p| !p.is_empty())
}

fn strip_sub_prefix(git_path: &str, sub_prefix: Option<&str>) -> Option<String> {
    match sub_prefix {
        Some(prefix) => {
            let with_slash = format!("{prefix}/");
            git_path.strip_prefix(&with_slash).map(str::to_string)
        }
        None => Some(git_path.to_string()),
    }
}

fn scope_changes(
    root: &Path,
    git_root: &Path,
    raw: &[FileChange],
    default_ignores: &[&str],
    user_ignores: &[String],
) -> Vec<ScopedChange> {
    let sub_prefix = repo_sub_prefix(root, git_root);

    let mut out = Vec::new();
    for ch in raw {
        let git_path = ch.path.replace('\\', "/");
        let Some(rel_path) = strip_sub_prefix(&git_path, sub_prefix.as_deref()) else {
            continue;
        };

        if is_ignored(&rel_path, default_ignores, user_ignores) {
            continue;
        }

        let old_git_path = match &ch.status {
            FileStatus::Renamed { old_path } => Some(old_path.replace('\\', "/")),
            _ => None,
        };

        out.push(ScopedChange {
            rel_path,
            git_path,
            old_git_path,
            status: ch.status.clone(),
        });
    }
    out
}

fn read_current_file(
    root: &Path,
    git_root: Option<&Path>,
    staged: bool,
    rel_path: &str,
    git_path: &str,
) -> Option<String> {
    if staged
        && let Some(gr) = git_root
        && let Some(s) = git::file_at_ref(gr, "", git_path)
    {
        return Some(s);
    }
    fs::read_to_string(root.join(rel_path)).ok()
}

fn normalize_rel(p: &Path) -> String {
    p.to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

pub(crate) fn is_ignored(rel_path: &str, default_ignores: &[&str], user_ignores: &[String]) -> bool {
    let rel = rel_path.trim_start_matches("./");
    if rel
        .split('/')
        .any(|seg| default_ignores.contains(&seg))
    {
        return true;
    }

    for raw in user_ignores {
        let pat = raw.trim().replace('\\', "/");
        let pat = pat.trim_start_matches("./");
        if pat.is_empty() {
            continue;
        }
        if crate::policy::path_matches_glob(pat, rel) {
            return true;
        }
        let clean = pat.trim_end_matches('/');
        if !clean.contains('/')
            && rel
                .split('/')
                .any(|seg| crate::policy::path_matches_glob(clean, seg))
        {
            return true;
        }
    }

    false
}

fn collect_repo_asserting_helpers<'a>(
    opts: &CheckOptions,
    repo_files: &[RepoFile<'a>],
    registry: &'a LanguageRegistry,
) -> Vec<(String, String, Vec<String>)> {
    let mut out = Vec::new();
    for rf in repo_files {
        if !is_test_support_file(&rf.rel_path, rf.is_test) {
            continue;
        }
        let Ok(src) = fs::read_to_string(&rf.abs_path) else {
            continue;
        };
        let helpers = parse::asserting_helpers(&src, rf.lang);
        if !helpers.is_empty() {
            out.push((rf.rel_path.clone(), rf.lang.id.clone(), helpers));
        }
    }
    let _ = (opts, registry);
    out
}

fn is_test_support_file(rel_path: &str, is_test: bool) -> bool {
    if is_test {
        return true;
    }
    let lower = rel_path.to_ascii_lowercase();
    lower.contains("/tests/")
        || lower.contains("/test/")
        || lower.contains("/__tests__/")
        || lower.contains("/spec/")
        || lower.contains("/cypress/")
        || lower.contains("/e2e/")
        || lower.contains("/support/")
        || lower.contains("helper")
        || lower.starts_with("tests/")
        || lower.starts_with("test/")
}

fn helpers_for_file(
    index: &[(String, String, Vec<String>)],
    root: &Path,
    rel_path: &str,
    lang: &LanguageSpec,
) -> Vec<String> {
    let proj = detect_project_root(root, rel_path);
    let workspace = detect_workspace_root(root, rel_path);
    let mut helpers = Vec::new();
    for (helper_path, lang_id, names) in index {
        if lang_id != &lang.id || helper_path == rel_path {
            continue;
        }
        let helper_proj = detect_project_root(root, helper_path);
        let same_project = helper_proj == proj;
        let sibling = workspace.as_ref().is_some_and(|ws| {
            workspace_root_for_project(root, &helper_proj).as_ref() == Some(ws)
        });
        if same_project || sibling {
            helpers.extend(names.iter().cloned());
        }
    }
    helpers
}

fn assertion_examples(lang_id: &str, uses_node_assert: bool) -> &'static str {
    match lang_id {
        "typescript" | "javascript" if uses_node_assert => {
            "`assert.equal(actual, expected)` / `assert.deepEqual(...)` from `node:assert`"
        }
        "typescript" | "javascript" => {
            "`expect(result).toEqual(expected)` or `assert.strictEqual(actual, expected)`"
        }
        "python" => "`assert result == expected`, `self.assertEqual(actual, expected)`, or `pytest.raises(ValueError)`",
        "java" => "`assertEquals(expected, actual)`, `assertThat(result).isEqualTo(expected)`, or `assertThrows(...)`",
        "kotlin" => "`assertEquals(expected, actual)`, `result shouldBe expected`, or `assertThrows(...)` / `shouldThrow<...> { ... }`",
        "csharp" => "`Assert.Equal(expected, actual)` or `result.Should().Be(expected)`",
        "go" => "`if got != want { t.Errorf(...) }` or `require.Equal(t, want, got)`",
        "rust" => "`assert_eq!(actual, expected)`, `assert!(cond)`, or `#[should_panic]`",
        "php" => "`$this->assertSame($expected, $actual)` or `expect($result)->toBe($expected)`",
        "cpp" => "`EXPECT_EQ(actual, expected)`, `ASSERT_TRUE(cond)`, or `REQUIRE(actual == expected)`",
        _ => "assertions comparing actual return values or state against expected values",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ExternalPlugin;
    use std::process::Command;

    #[test]
    fn ignore_matches_dirs_prefixes_and_globs() {
        let defaults = config::default_ignore_dirs();
        let user = vec![
            "generated/".to_string(),
            "*.gen.go".to_string(),
            "docs/internal".to_string(),
        ];
        assert!(is_ignored("node_modules/pkg/index.js", defaults, &user));
        assert!(is_ignored("generated/client.ts", defaults, &user));
        assert!(is_ignored("src/generated/client.ts", defaults, &user));
        assert!(is_ignored("pkg/api.gen.go", defaults, &user));
        assert!(is_ignored("docs/internal/spec.py", defaults, &user));
        assert!(!is_ignored("src/service.ts", defaults, &user));
    }

    fn git_cmd(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .expect("git command failed");
        assert!(
            status.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&status.stderr)
        );
    }

    #[test]
    fn end_to_end_guardrails_and_plugins() {
        let tmp = std::env::temp_dir().join(format!("keenrule_e2e_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("src")).unwrap();
        fs::create_dir_all(tmp.join("tests")).unwrap();

        git_cmd(&tmp, &["init", "-q"]);
        git_cmd(&tmp, &["config", "user.email", "test@example.com"]);
        git_cmd(&tmp, &["config", "user.name", "Test"]);

        // Initial commit with baseline Python + Rust files
        fs::write(
            tmp.join("src/calc.py"),
            "def add(a, b):\n    return a + b\n",
        )
        .unwrap();
        fs::write(
            tmp.join("tests/test_calc.py"),
            "from src.calc import add\n\ndef test_add():\n    assert add(1, 2) == 3\n\ndef test_keep():\n    assert add(2, 2) == 4\n",
        )
        .unwrap();
        fs::write(
            tmp.join("tests/test_old.py"),
            "def test_obsolete():\n    assert 1 == 1\n",
        )
        .unwrap();
        fs::write(
            tmp.join("src/inline.rs"),
            "pub fn live() -> i32 { 1 }\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn it_works() {\n        assert_eq!(live(), 1);\n    }\n}\n",
        )
        .unwrap();

        git_cmd(&tmp, &["add", "."]);
        git_cmd(&tmp, &["commit", "-q", "-m", "init"]);

        // Introduce violations:
        // 1) Modify src/inline.rs without updating inline tests -> KEEN001, plus dead helper -> KEEN006
        fs::write(
            tmp.join("src/inline.rs"),
            "pub fn live() -> i32 { 1 }\nfn unused_helper() -> i32 { 99 }\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn it_works() {\n        assert_eq!(live(), 1);\n    }\n}\n",
        )
        .unwrap();
        // 2) Delete tests/test_old.py -> KEEN002 (1 test)
        fs::remove_file(tmp.join("tests/test_old.py")).unwrap();
        // 3) Modify tests/test_calc.py: remove test_keep (KEEN002), skip test_add (KEEN003),
        //    add test_empty (KEEN004) and test_tautology (KEEN005)
        fs::write(
            tmp.join("tests/test_calc.py"),
            "import pytest\nfrom src.calc import add\n\n@pytest.mark.skip\ndef test_add():\n    assert add(1, 2) == 3\n\ndef test_empty():\n    add(1, 2)\n\ndef test_tautology():\n    assert True\n",
        )
        .unwrap();

        let mut cfg = Config::default();
        cfg.plugins.push(ExternalPlugin {
            name: "fail-py".into(),
            command: "sh".into(),
            args: vec!["-c".into(), "echo 'boom from plugin' >&2; exit 1".into()],
            languages: vec!["python".into()],
        });
        cfg.plugins.push(ExternalPlugin {
            name: "skip-go".into(),
            command: "sh".into(),
            args: vec!["-c".into(), "exit 1".into()],
            languages: vec!["go".into()],
        });

        let registry = LanguageRegistry::build(&cfg).unwrap();
        let opts = CheckOptions {
            root: tmp.clone(),
            base_ref: "HEAD".into(),
            staged: false,
            all: false,
            only: None,
            skip: vec![],
            no_cache: false,
            coverage_file: None,
            min_coverage: 80.0,
        };

        let report = run_checks(&opts, &cfg, &registry).unwrap();
        let codes: Vec<&str> = report.findings.iter().map(|f| f.code.as_str()).collect();

        assert!(!report.passed);
        assert!(codes.contains(&"KEEN001"), "missing KEEN001: {codes:?}");
        assert!(codes.contains(&"KEEN002"), "missing KEEN002: {codes:?}");
        assert!(codes.contains(&"KEEN003"), "missing KEEN003: {codes:?}");
        assert!(codes.contains(&"KEEN004"), "missing KEEN004: {codes:?}");
        assert!(codes.contains(&"KEEN005"), "missing KEEN005: {codes:?}");
        assert!(codes.contains(&"KEEN006"), "missing KEEN006: {codes:?}");
        assert!(codes.contains(&"KEEN_PLUGIN"), "missing KEEN_PLUGIN: {codes:?}");
        assert!(report.checks_run.contains(&"plugin:fail-py".to_string()));
        assert!(!report.checks_run.contains(&"plugin:skip-go".to_string()));

        // Verify --only filtering works cleanly
        let only_opts = CheckOptions {
            only: Some(vec!["dead-code".into()]),
            ..opts
        };
        let only_report = run_checks(&only_opts, &Config::default(), &registry).unwrap();
        assert_eq!(only_report.checks_run, vec!["dead-code"]);
        assert_eq!(only_report.findings.len(), 1);
        assert_eq!(only_report.findings[0].code, "KEEN006");
        assert_eq!(
            only_report.findings[0].symbol.as_deref(),
            Some("unused_helper")
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn require_tests_rejects_comment_blank_and_shrinking_test_edits() {
        let tmp = std::env::temp_dir().join(format!("keenrule_substantive_tests_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("src")).unwrap();
        fs::create_dir_all(tmp.join("tests")).unwrap();

        git_cmd(&tmp, &["init", "-q"]);
        git_cmd(&tmp, &["config", "user.email", "test@example.com"]);
        git_cmd(&tmp, &["config", "user.name", "Test"]);

        fs::write(tmp.join("src/calc.py"), "def add(a, b):\n    return a + b\n").unwrap();
        fs::write(
            tmp.join("tests/test_calc.py"),
            "from src.calc import add\n\ndef test_add():\n    assert add(1, 2) == 3\n\ndef test_zero():\n    assert add(0, 0) == 0\n",
        )
        .unwrap();
        fs::write(
            tmp.join("src/inline.rs"),
            "pub fn live() -> i32 { 1 }\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn it_works() {\n        assert_eq!(live(), 1);\n    }\n}\n",
        )
        .unwrap();

        git_cmd(&tmp, &["add", "."]);
        git_cmd(&tmp, &["commit", "-q", "-m", "init"]);

        // Modify production files and make only comment/blank edits to tests (and inline #[cfg(test)]).
        fs::write(
            tmp.join("src/calc.py"),
            "def add(a, b):\n    return a + b\n\ndef sub(a, b):\n    return a - b\n",
        )
        .unwrap();
        fs::write(
            tmp.join("tests/test_calc.py"),
            "from src.calc import add\n\n# touched test file\n\ndef test_add():\n    assert add(1, 2) == 3  # inline comment\n\ndef test_zero():\n    assert add(0, 0) == 0\n",
        )
        .unwrap();
        fs::write(
            tmp.join("src/inline.rs"),
            "pub fn live() -> i32 { 1 }\npub fn extra() -> i32 { 2 }\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    // touched inline tests\n\n    #[test]\n    fn it_works() {\n        assert_eq!(live(), 1);\n    }\n}\n",
        )
        .unwrap();

        let cfg = Config::default();
        let registry = LanguageRegistry::build(&cfg).unwrap();
        let opts = CheckOptions {
            root: tmp.clone(),
            base_ref: "HEAD".into(),
            staged: false,
            all: false,
            only: Some(vec!["require-tests".into()]),
            skip: vec![],
            no_cache: false,
            coverage_file: None,
            min_coverage: 80.0,
        };

        let report = run_checks(&opts, &cfg, &registry).unwrap();
        let files: Vec<&str> = report.findings.iter().map(|f| f.file.as_str()).collect();
        assert_eq!(files, vec!["src/calc.py", "src/inline.rs"]);

        // Deleting a test from test_calc.py must not satisfy KEEN001 either.
        fs::write(
            tmp.join("tests/test_calc.py"),
            "from src.calc import add\n\ndef test_add():\n    assert add(1, 2) == 3\n",
        )
        .unwrap();
        let shrunk = run_checks(&opts, &cfg, &registry).unwrap();
        let shrunk_files: Vec<&str> = shrunk.findings.iter().map(|f| f.file.as_str()).collect();
        assert_eq!(shrunk_files, vec!["src/calc.py", "src/inline.rs"]);

        // Comment-only newly added test file must not satisfy KEEN001 either.
        fs::write(
            tmp.join("tests/test_calc.py"),
            "from src.calc import add\n\ndef test_add():\n    assert add(1, 2) == 3\n\ndef test_zero():\n    assert add(0, 0) == 0\n",
        )
        .unwrap();
        fs::write(tmp.join("tests/test_blank.py"), "# placeholder\n\n").unwrap();
        let blank_added = run_checks(&opts, &cfg, &registry).unwrap();
        let blank_files: Vec<&str> = blank_added.findings.iter().map(|f| f.file.as_str()).collect();
        assert_eq!(blank_files, vec!["src/calc.py", "src/inline.rs"]);

        // Adding a real test clears KEEN001 for src/calc.py while src/inline.rs stays flagged.
        fs::write(
            tmp.join("tests/test_calc.py"),
            "from src.calc import add, sub\n\ndef test_add():\n    assert add(1, 2) == 3\n\ndef test_zero():\n    assert add(0, 0) == 0\n\ndef test_sub():\n    assert sub(3, 1) == 2\n",
        )
        .unwrap();
        let updated = run_checks(&opts, &cfg, &registry).unwrap();
        let updated_files: Vec<&str> = updated.findings.iter().map(|f| f.file.as_str()).collect();
        assert_eq!(updated_files, vec!["src/inline.rs"]);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn detects_homebrew_manifests_without_skipping_ruby_app_code() {
        let cask_double = "cask \"elsewhen\" do\n  version \"1.1.0\"\nend\n";
        let cask_single = "cask 'md-previewer' do\n  version '0.4.0'\nend\n";
        let formula = "class Keenrule < Formula\n  desc \"Guardrail CLI\"\nend\n";
        let ruby_app = "class Billing\n  def charge(amount)\n    amount\n  end\nend\n";

        assert!(is_homebrew_manifest("Casks/elsewhen.rb", cask_double));
        assert!(is_homebrew_manifest("Casks/md-previewer.rb", cask_single));
        assert!(is_homebrew_manifest("Formula/keenrule.rb", formula));

        let kt_hint = assertion_examples("kotlin", false);
        assert!(kt_hint.contains("assertThrows(...)"), "{kt_hint}");
        assert!(kt_hint.contains("shouldThrow<...> { ... }"), "{kt_hint}");
        assert!(!kt_hint.contains("assertThrows<"), "{kt_hint}");
        assert!(is_homebrew_manifest("packaging/homebrew/keenrule.rb", formula));
        assert!(is_homebrew_manifest("tap\\Casks\\elsewhen.rb", cask_double));

        assert!(!is_homebrew_manifest("lib/app.rb", ruby_app));
        assert!(!is_homebrew_manifest("lib/formula/tax.rb", formula));
        assert!(!is_homebrew_manifest("app/models/cask.rb", cask_double));
        assert!(!is_homebrew_manifest("src/formula/calc.rb", ruby_app));
        assert!(!is_homebrew_manifest("Casks/helper.rb", ruby_app));
        assert!(!is_homebrew_manifest("Formula/README.md", formula));
    }
}
