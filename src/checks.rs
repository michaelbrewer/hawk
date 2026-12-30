use crate::agent_cfg;
use crate::cache::{self, CachedDecl, CachedFileEntry, CachedTestCase, ScanCache};
use crate::ci_sec;
use crate::config::{self, Config};
use crate::deps;
use crate::exposure;
use crate::coverage;
use crate::git::{self, FileChange, FileStatus};
use crate::lang::{LanguageRegistry, LanguageSpec};
use crate::parse::{self, DeclaredSymbol, TestCase};
use crate::plugins;
use crate::report::{CheckReport, Finding, ReportSummary, Severity};
use crate::secrets;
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
    repo_files: &'a [RepoFile<'a>],
    registry: &'a LanguageRegistry,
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

    let default_ignores = config::default_ignore_dirs();
    let repo_files = walk_repo_files(&opts.root, default_ignores, &cfg.ignore, registry);

    let mut languages_detected: BTreeSet<String> = repo_files
        .iter()
        .map(|f| f.lang.id.clone())
        .collect();

    let git_root = git::repo_root(&opts.root);
    let in_git_repo = git_root.is_some();
    let has_base = git_root
        .as_deref()
        .is_some_and(|gr| git::has_ref(gr, &opts.base_ref));

    let changes = if let Some(ref gr) = git_root {
        let raw = git::changed_files(gr, &opts.base_ref, opts.staged)?;
        scope_changes(&opts.root, gr, raw, default_ignores, &cfg.ignore)
    } else {
        Vec::new()
    };

    for ch in &changes {
        if let Some(lang) = registry.for_path(Path::new(&ch.rel_path)) {
            languages_detected.insert(lang.id.clone());
        }
    }

    let mut findings = Vec::new();

    // 1. HAWK001: require-tests
    if run_require_tests && in_git_repo && let Some(ref gr) = git_root {
        check_require_tests(opts, gr, has_base, &changes, registry, &mut findings);
    }

    // 2. HAWK002 & HAWK003: no-removed-tests
    if run_no_removed_tests && has_base && let Some(ref gr) = git_root {
        check_no_removed_tests(opts, gr, &changes, registry, &mut findings);
    }

    let scan_ctx = ScanCtx {
        opts,
        cfg,
        git_root: git_root.as_deref(),
        in_git_repo,
        changes: &changes,
        repo_files: &repo_files,
        registry,
    };

    // Single-pass incremental disk cache (.hawk/cache.json) shared across full-repo phases.
    let use_disk_cache = !opts.no_cache && std::env::var_os("HAWK_NO_CACHE").is_none();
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
        let dirty = populate_repo_cache(&repo_files, &mut loaded);
        if use_disk_cache && dirty {
            let _ = loaded.save(&cpath);
        }
        Some(loaded)
    } else {
        None
    };

    // 3. HAWK004 & HAWK005: require-assertions
    if run_require_assertions {
        check_require_assertions(&scan_ctx, scan_cache.as_ref(), &mut findings);
    }

    // 4. HAWK006: dead-code (parallel repo-wide identifier scan)
    if run_dead_code {
        check_dead_code(&scan_ctx, scan_cache.as_ref(), &mut findings);
    }

    // 5. HAWK007: no-secrets
    if run_no_secrets {
        check_no_secrets(&scan_ctx, scan_cache.as_ref(), &mut findings);
    }

    // 5b. HAWK011: backend-exposure (public secret env vars, client service-role, RLS, Firebase)
    if run_backend_exposure {
        check_backend_exposure(&scan_ctx, &mut findings);
    }

    // 5c. HAWK012 / HAWK013: diff-aware agent config and dependency review
    if run_agent_config {
        check_agent_config(&scan_ctx, has_base, &mut findings);
    }
    if run_dependency_review {
        check_dependency_review(&scan_ctx, has_base, &mut findings);
    }

    // 6. HAWK008: ci-supply-chain (GitHub Actions, GitLab CI, Dockerfiles, Kubernetes)
    let mut ci_files_scanned = 0usize;
    let mut ci_bytes_scanned = 0u64;
    if run_ci_supply_chain {
        (ci_files_scanned, ci_bytes_scanned) =
            check_ci_supply_chain(&scan_ctx, has_base, &mut findings);
    }

    // 7. HAWK009: diff-coverage (when --coverage <path> is supplied)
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

    // 8. HAWK010: tamper-detection (diff-aware; evaluated against the base revision)
    if run_tamper
        && let Some(ref snap) = base_snapshot
        && let Some(ref gr) = git_root
    {
        let raw_changes = git::changed_files(gr, &opts.base_ref, opts.staged)?;
        // Compare against the config this scan actually loaded, including `--config`.
        let scan_findings = findings.clone();
        findings.extend(tamper::scan_tamper(
            &opts.root,
            &opts.base_ref,
            opts.staged,
            snap,
            current_cfg,
            &raw_changes,
            &scan_findings,
        ));
    }

    // 9. External structured plugins (parallel, argv-only; respects --only / --skip plugins)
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
        tool: "hawk".to_string(),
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
        ".hawk.toml",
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
    findings: &mut Vec<Finding>,
) {
    // Scope test coverage per (monorepo project root, language) so tests in one sub-project
    // never mask untested production code in another sub-project.
    let mut project_langs_with_tests: HashSet<(String, &str)> = HashSet::new();
    for ch in changes {
        if matches!(ch.status, FileStatus::Deleted) {
            continue;
        }
        if let Some(lang) = registry.for_path(Path::new(&ch.rel_path))
            && lang.is_test_file(&ch.rel_path)
            && has_substantive_test_diff(opts, git_root, has_base, ch, lang)
        {
            let proj = detect_project_root(&opts.root, &ch.rel_path);
            project_langs_with_tests.insert((proj, lang.id.as_str()));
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

        let added = git::added_lines(git_root, &opts.base_ref, opts.staged, &ch.git_path);
        if !parse::has_substantive_code(&added, lang) {
            continue;
        }

        let proj = detect_project_root(&opts.root, &ch.rel_path);
        if project_langs_with_tests.contains(&(proj.clone(), lang.id.as_str())) {
            continue;
        }

        if lang.inline_tests
            && has_inline_test_update(opts, git_root, has_base, ch, lang, &added)
        {
            continue;
        }

        let scope_note = if proj.is_empty() {
            String::new()
        } else {
            format!(" in project '{proj}'")
        };

        findings.push(Finding {
            code: "HAWK001".to_string(),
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
                ch.rel_path, lang.suggested_test_hint
            ),
        });
    }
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

fn check_no_removed_tests(
    opts: &CheckOptions,
    git_root: &Path,
    changes: &[ScopedChange],
    registry: &LanguageRegistry,
    findings: &mut Vec<Finding>,
) {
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
                    let count = base_tests.len();
                    findings.push(Finding {
                        code: "HAWK002".to_string(),
                        check: "no-removed-tests".to_string(),
                        severity: Severity::Error,
                        language: Some(lang.id.clone()),
                        file: ch.rel_path.clone(),
                        line: None,
                        symbol: None,
                        message: format!(
                            "Deleted test file '{}' containing {} test(s).",
                            ch.rel_path, count
                        ),
                        fix: format!(
                            "Restore test file '{}' ({} test(s)) and fix any failing tests rather than deleting them, or confirm intentional removal with the user.",
                            ch.rel_path, count
                        ),
                    });
                }
            }
            FileStatus::Modified | FileStatus::Renamed { .. } => {
                let base_path = ch.old_git_path.as_deref().unwrap_or(&ch.git_path);
                let Some(base_src) = git::file_at_ref(git_root, &opts.base_ref, base_path) else {
                    continue;
                };
                let Some(curr_src) = read_current_file(
                    &opts.root,
                    Some(git_root),
                    opts.staged,
                    &ch.rel_path,
                    &ch.git_path,
                ) else {
                    continue;
                };

                let base_tests = parse::extract_tests(&base_src, lang);
                let curr_tests = parse::extract_tests(&curr_src, lang);

                let curr_names: HashSet<&str> =
                    curr_tests.iter().map(|t| t.name.as_str()).collect();
                for bt in &base_tests {
                    if !curr_names.contains(bt.name.as_str()) {
                        findings.push(Finding {
                            code: "HAWK002".to_string(),
                            check: "no-removed-tests".to_string(),
                            severity: Severity::Error,
                            language: Some(lang.id.clone()),
                            file: ch.rel_path.clone(),
                            line: Some(bt.line),
                            symbol: Some(bt.name.clone()),
                            message: format!(
                                "Test '{}' was removed from '{}'.",
                                bt.name, ch.rel_path
                            ),
                            fix: format!(
                                "Restore test '{}' in '{}' and make it pass, or explain intentional removal before deleting existing test coverage.",
                                bt.name, ch.rel_path
                            ),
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
                            code: "HAWK003".to_string(),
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
                        });
                    }
                }
            }
            FileStatus::Added => {}
        }
    }
}

fn populate_repo_cache(repo_files: &[RepoFile<'_>], cache: &mut ScanCache) -> bool {
    let worker_count = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(repo_files.len().max(1));
    let chunk_size = repo_files.len().div_ceil(worker_count).max(1);

    let mut updates: Vec<(String, CachedFileEntry)> = Vec::new();
    {
        let existing: &ScanCache = cache;
        thread::scope(|scope| {
            let mut handles = Vec::with_capacity(worker_count);
            for chunk in repo_files.chunks(chunk_size) {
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
                            parse::extract_symbols(&content, rf.lang, &rf.rel_path)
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

fn check_require_assertions(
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
    let mut targets: Vec<(String, Option<String>, &LanguageSpec)> = Vec::new();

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
                targets.push((ch.rel_path.clone(), Some(ch.git_path.clone()), lang));
            }
        }
    }

    for (rel_path, git_path, lang) in targets {
        let tests: Vec<TestCase> = if git_path.is_none()
            && let Some(entry) = scan_cache.and_then(|c| c.files.get(&rel_path))
        {
            entry.tests.iter().map(TestCase::from).collect()
        } else {
            let src = match git_path {
                Some(ref gp) => read_current_file(&opts.root, git_root, opts.staged, &rel_path, gp),
                None => fs::read_to_string(opts.root.join(&rel_path)).ok(),
            };
            let Some(src) = src else {
                continue;
            };
            parse::extract_tests(&src, lang)
        };

        for test in tests {
            if test.skipped {
                continue;
            }
            if !test.has_assertion {
                findings.push(Finding {
                    code: "HAWK004".to_string(),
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
                        assertion_examples(&lang.id)
                    ),
                });
            } else if test.tautological_only {
                findings.push(Finding {
                    code: "HAWK005".to_string(),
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
                        assertion_examples(&lang.id)
                    ),
                });
            }
        }
    }
}

fn check_dead_code(
    ctx: &ScanCtx<'_>,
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
                let syms = parse::extract_symbols(staged_content, rf.lang, &rf.rel_path);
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
            let syms = parse::extract_symbols(&content, rf.lang, &rf.rel_path);
            if !syms.is_empty() {
                scanned_symbols.push((rf.rel_path.clone(), rf.lang.id.clone(), syms));
            }
        }
    }

    for (rel_path, lang, content) in extra_staged_targets {
        let stripped = parse::strip_for_references_lang(&content, lang);
        parse::count_identifiers(&stripped, &mut ident_counts);
        let syms = parse::extract_symbols(&content, lang, &rel_path);
        if !syms.is_empty() {
            scanned_symbols.push((rel_path, lang.id.clone(), syms));
        }
    }

    // Count identifier references in doc/template files (.mdx, .vue, .svelte, .astro)
    // so Storybook MDX docs and component templates don't trigger dead-code false positives.
    for doc_path in list_reference_only_files(&opts.root, config::default_ignore_dirs(), &cfg.ignore) {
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

    for (rel_path, lang_id, syms) in scanned_symbols {
        for sym in syms {
            if sym.is_entrypoint || sym.is_test || sym.is_ignored {
                continue;
            }
            let total_occurrences = ident_counts.get(&sym.name).copied().unwrap_or(0);
            let decl_count = decl_counts.get(&sym.name).copied().unwrap_or(1);
            if total_occurrences <= decl_count {
                findings.push(Finding {
                    code: "HAWK006".to_string(),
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
                    fix: format!(
                        "Symbol '{}' has 0 references anywhere in the repo. Wire it up in production code, delete it if unused, or if invoked dynamically by a framework, add its annotation/name to `.hawk.toml` or mark it with `hawk:ignore`.",
                        sym.name
                    ),
                });
            }
        }
    }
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
        for (rel_path, abs_path) in
            list_extra_secret_files(&opts.root, config::default_ignore_dirs(), &ctx.cfg.ignore)
        {
            if scanned_paths.contains(rel_path.as_str()) {
                continue;
            }
            if let Ok(content) = fs::read_to_string(&abs_path) {
                findings.extend(secrets::scan_secrets(&rel_path, &content, None));
            }
        }
        return;
    }

    for ch in changes {
        if matches!(ch.status, FileStatus::Deleted) {
            continue;
        }
        let Some(content) =
            read_current_file(&opts.root, git_root, opts.staged, &ch.rel_path, &ch.git_path)
        else {
            continue;
        };
        let lang_id = registry.for_path(Path::new(&ch.rel_path)).map(|l| l.id.as_str());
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

    // Diff scans skip default-ignored dirs such as `.claude/`. Still scan committed
    // agent settings, MCP configs, and chat logs so pasted secrets cannot hide there.
    if let Some(gr) = git_root
        && let Ok(raw) = git::changed_files(gr, &opts.base_ref, opts.staged)
    {
        let already: HashSet<&str> = changes.iter().map(|c| c.rel_path.as_str()).collect();
        for ch in raw {
            if matches!(ch.status, FileStatus::Deleted) {
                continue;
            }
            let rel = ch.path.replace('\\', "/");
            if already.contains(rel.as_str()) || !secrets::is_agent_secret_path(&rel) {
                continue;
            }
            if let Some(content) =
                read_current_file(&opts.root, git_root, opts.staged, &rel, &ch.path)
            {
                let revealed = if let Some(gr) = git_root {
                    let old = git::file_at_ref(gr, &opts.base_ref, &ch.path).unwrap_or_default();
                    tamper::reveal_new_suppressions(&old, &content)
                } else {
                    content
                };
                findings.extend(secrets::scan_secrets(&rel, &revealed, None));
            }
        }
    }
}

fn repo_looks_like_supabase(root: &Path) -> bool {
    if root.join("supabase").join("config.toml").is_file() {
        return true;
    }
    fs::read_to_string(root.join("package.json"))
        .ok()
        .is_some_and(|s| s.contains("@supabase/"))
}

fn check_backend_exposure(ctx: &ScanCtx<'_>, findings: &mut Vec<Finding>) {
    let ScanCtx {
        opts,
        git_root,
        in_git_repo,
        changes,
        ..
    } = *ctx;
    let supabase_repo = repo_looks_like_supabase(&opts.root);

    if opts.all || !in_git_repo {
        for (rel_path, abs_path) in list_exposure_files(
            &opts.root,
            config::default_ignore_dirs(),
            &ctx.cfg.ignore,
        ) {
            if let Ok(content) = fs::read_to_string(&abs_path) {
                findings.extend(exposure::scan_exposure(
                    &rel_path,
                    &content,
                    supabase_repo,
                ));
            }
        }
        return;
    }

    for ch in changes {
        if matches!(ch.status, FileStatus::Deleted) || !exposure::is_exposure_scan_path(&ch.rel_path)
        {
            continue;
        }
        let Some(content) =
            read_current_file(&opts.root, git_root, opts.staged, &ch.rel_path, &ch.git_path)
        else {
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
        findings.extend(exposure::scan_exposure(
            &ch.rel_path,
            &revealed,
            supabase_repo,
        ));
    }
}

fn check_agent_config(ctx: &ScanCtx<'_>, has_base: bool, findings: &mut Vec<Finding>) {
    let ScanCtx {
        opts,
        git_root,
        changes,
        ..
    } = *ctx;
    if !has_base {
        return;
    }
    for ch in changes {
        if matches!(ch.status, FileStatus::Deleted) || !agent_cfg::is_agent_config_path(&ch.rel_path)
        {
            continue;
        }
        let Some(curr) =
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
        findings.extend(agent_cfg::scan_agent_config_diff(&ch.rel_path, &old, &curr));
    }

    // `.claude/` is default-ignored; still review committed agent settings in the diff.
    if let Some(gr) = git_root
        && let Ok(raw) = git::changed_files(gr, &opts.base_ref, opts.staged)
    {
        let already: HashSet<&str> = changes.iter().map(|c| c.rel_path.as_str()).collect();
        for ch in raw {
            if matches!(ch.status, FileStatus::Deleted) {
                continue;
            }
            let rel = ch.path.replace('\\', "/");
            if already.contains(rel.as_str()) || !agent_cfg::is_agent_config_path(&rel) {
                continue;
            }
            let Some(curr) = read_current_file(&opts.root, git_root, opts.staged, &rel, &ch.path)
            else {
                continue;
            };
            let old = git::file_at_ref(gr, &opts.base_ref, &ch.path).unwrap_or_default();
            findings.extend(agent_cfg::scan_agent_config_diff(&rel, &old, &curr));
        }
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
        for (rel_path, abs_path) in
            list_manifest_files(&opts.root, config::default_ignore_dirs(), &ctx.cfg.ignore)
        {
            if let Ok(content) = fs::read_to_string(&abs_path) {
                // Full scans only report typosquats; "newly added" needs a diff.
                findings.extend(scan_manifest_typosquats(&rel_path, &content));
            }
        }
        return;
    }

    if !has_base {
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
        findings.extend(deps::scan_dependency_diff(&ch.rel_path, &old, &curr));
    }
}

fn scan_manifest_typosquats(rel_path: &str, content: &str) -> Vec<Finding> {
    deps::scan_dependency_diff(rel_path, "", content)
        .into_iter()
        .filter(|f| {
            f.symbol
                .as_deref()
                .is_some_and(|s| s.starts_with("typosquat:"))
        })
        .collect()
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
        for (rel_path, abs_path) in
            list_ci_and_container_files(&opts.root, config::default_ignore_dirs(), &cfg.ignore)
        {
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
    default_ignores: &[&str],
    user_ignores: &[String],
) -> Vec<(String, PathBuf)> {
    const SECRET_EXTS: &[&str] = &[
        "env", "yml", "yaml", "json", "toml", "tfvars", "ini", "conf", "properties", "cfg",
    ];
    let is_secret_bearing = |rel: &str| {
        if secrets::is_agent_secret_path(rel) {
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

    if let Some(git_files) = git::list_non_ignored_files(root) {
        let mut seen = HashSet::with_capacity(git_files.len());
        return git_files
            .into_iter()
            .filter(|rel| seen.insert(rel.clone()))
            .filter(|rel| {
                secrets::is_agent_secret_path(rel)
                    || !is_ignored(rel, default_ignores, user_ignores)
            })
            .filter(|rel| is_secret_bearing(rel))
            .filter_map(|rel| {
                let abs = root.join(&rel);
                abs.is_file().then_some((rel, abs))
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
        secrets::is_agent_secret_path(&rel_str)
            || !is_ignored(&rel_str, default_ignores, user_ignores)
            || rel_str.split('/').any(|seg| {
                matches!(
                    seg,
                    ".cursor" | ".claude" | ".codex" | ".gemini" | ".grok" | ".agents"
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
        if is_secret_bearing(&rel_path)
            && (secrets::is_agent_secret_path(&rel_path)
                || !is_ignored(&rel_path, default_ignores, user_ignores))
        {
            out.push((rel_path, entry.into_path()));
        }
    }
    out
}

fn list_matching_repo_files(
    root: &Path,
    default_ignores: &[&str],
    user_ignores: &[String],
    pred: impl Fn(&str) -> bool,
) -> Vec<(String, PathBuf)> {
    if let Some(git_files) = git::list_non_ignored_files(root) {
        let mut seen = HashSet::with_capacity(git_files.len());
        return git_files
            .into_iter()
            .filter(|rel| seen.insert(rel.clone()))
            .filter(|rel| !is_ignored(rel, default_ignores, user_ignores))
            .filter(|rel| pred(rel))
            .filter_map(|rel| {
                let abs = root.join(&rel);
                abs.is_file().then_some((rel, abs))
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

fn list_exposure_files(
    root: &Path,
    default_ignores: &[&str],
    user_ignores: &[String],
) -> Vec<(String, PathBuf)> {
    list_matching_repo_files(root, default_ignores, user_ignores, |rel| {
        exposure::is_exposure_scan_path(rel)
    })
}

fn list_manifest_files(
    root: &Path,
    default_ignores: &[&str],
    user_ignores: &[String],
) -> Vec<(String, PathBuf)> {
    list_matching_repo_files(root, default_ignores, user_ignores, deps::is_manifest_path)
}

fn list_ci_and_container_files(
    root: &Path,
    default_ignores: &[&str],
    user_ignores: &[String],
) -> Vec<(String, PathBuf)> {
    if let Some(git_files) = git::list_non_ignored_files(root) {
        let mut seen = HashSet::with_capacity(git_files.len());
        return git_files
            .into_iter()
            .filter(|rel| seen.insert(rel.clone()))
            .filter(|rel| !is_ignored(rel, default_ignores, user_ignores))
            .filter(|rel| ci_sec::is_ci_or_container_path(rel))
            .filter_map(|rel| {
                let abs = root.join(&rel);
                abs.is_file().then_some((rel, abs))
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
        if ci_sec::is_ci_or_container_path(&rel_path) {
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
    {
        return true;
    }
    content.lines().take(10).any(|line| {
        let l = line.to_ascii_lowercase();
        (l.contains("code generated") || l.contains("auto-generated") || l.contains("autogenerated"))
            && (l.contains("do not edit") || l.contains("generated by"))
    })
}

fn list_reference_only_files(
    root: &Path,
    default_ignores: &[&str],
    user_ignores: &[String],
) -> Vec<PathBuf> {
    const REF_EXTS: &[&str] = &["mdx", "vue", "svelte", "astro", "tftpl", "tfvars"];
    let matches_ext = |p: &Path| {
        p.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| REF_EXTS.iter().any(|&r| ext.eq_ignore_ascii_case(r)))
    };

    if let Some(git_files) = git::list_non_ignored_files(root) {
        return git_files
            .into_iter()
            .filter(|rel| !is_ignored(rel, default_ignores, user_ignores))
            .filter(|rel| matches_ext(Path::new(rel)))
            .map(|rel| root.join(rel))
            .filter(|abs| abs.is_file())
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
        if entry.file_type().is_file() && matches_ext(entry.path()) {
            out.push(entry.into_path());
        }
    }
    out
}

fn walk_repo_files<'a>(
    root: &Path,
    default_ignores: &[&str],
    user_ignores: &[String],
    registry: &'a LanguageRegistry,
) -> Vec<RepoFile<'a>> {
    let mut files = Vec::new();

    // Fast path inside git repos: respect .gitignore, nested .gitignores, and exclude worktrees/build artifacts.
    if let Some(git_files) = git::list_non_ignored_files(root) {
        let mut seen = HashSet::with_capacity(git_files.len());
        for rel_path in git_files {
            if !seen.insert(rel_path.clone()) {
                continue;
            }
            if is_ignored(&rel_path, default_ignores, user_ignores) {
                continue;
            }
            let Some(lang) = registry.for_path(Path::new(&rel_path)) else {
                continue;
            };
            let abs_path = root.join(&rel_path);
            if !abs_path.is_file() {
                continue;
            }
            let is_test = lang.is_test_file(&rel_path);
            files.push(RepoFile {
                rel_path,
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

fn scope_changes(
    root: &Path,
    git_root: &Path,
    raw: Vec<FileChange>,
    default_ignores: &[&str],
    user_ignores: &[String],
) -> Vec<ScopedChange> {
    let sub_prefix = root
        .canonicalize()
        .ok()
        .zip(git_root.canonicalize().ok())
        .and_then(|(r, g)| r.strip_prefix(&g).ok().map(normalize_rel))
        .filter(|p| !p.is_empty());

    let mut out = Vec::new();
    for ch in raw {
        let git_path = ch.path.replace('\\', "/");
        let rel_path = match &sub_prefix {
            Some(prefix) => {
                let with_slash = format!("{prefix}/");
                match git_path.strip_prefix(&with_slash) {
                    Some(rest) => rest.to_string(),
                    None => continue,
                }
            }
            None => git_path.clone(),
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
            status: ch.status,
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

fn is_ignored(rel_path: &str, default_ignores: &[&str], user_ignores: &[String]) -> bool {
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

fn assertion_examples(lang_id: &str) -> &'static str {
    match lang_id {
        "typescript" | "javascript" => "`expect(result).toEqual(expected)` or `assert.strictEqual(actual, expected)`",
        "python" => "`assert result == expected`, `self.assertEqual(actual, expected)`, or `pytest.raises(ValueError)`",
        "java" => "`assertEquals(expected, actual)`, `assertThat(result).isEqualTo(expected)`, or `assertThrows(...)`",
        "kotlin" => "`assertEquals(expected, actual)`, `result shouldBe expected`, or `assertThrows<...>`",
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
        let tmp = std::env::temp_dir().join(format!("hawk_e2e_{}", std::process::id()));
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
        // 1) Modify src/inline.rs without updating inline tests -> HAWK001, plus dead helper -> HAWK006
        fs::write(
            tmp.join("src/inline.rs"),
            "pub fn live() -> i32 { 1 }\nfn unused_helper() -> i32 { 99 }\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn it_works() {\n        assert_eq!(live(), 1);\n    }\n}\n",
        )
        .unwrap();
        // 2) Delete tests/test_old.py -> HAWK002 (1 test)
        fs::remove_file(tmp.join("tests/test_old.py")).unwrap();
        // 3) Modify tests/test_calc.py: remove test_keep (HAWK002), skip test_add (HAWK003),
        //    add test_empty (HAWK004) and test_tautology (HAWK005)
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
        assert!(codes.contains(&"HAWK001"), "missing HAWK001: {codes:?}");
        assert!(codes.contains(&"HAWK002"), "missing HAWK002: {codes:?}");
        assert!(codes.contains(&"HAWK003"), "missing HAWK003: {codes:?}");
        assert!(codes.contains(&"HAWK004"), "missing HAWK004: {codes:?}");
        assert!(codes.contains(&"HAWK005"), "missing HAWK005: {codes:?}");
        assert!(codes.contains(&"HAWK006"), "missing HAWK006: {codes:?}");
        assert!(codes.contains(&"HAWK_PLUGIN"), "missing HAWK_PLUGIN: {codes:?}");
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
        assert_eq!(only_report.findings[0].code, "HAWK006");
        assert_eq!(
            only_report.findings[0].symbol.as_deref(),
            Some("unused_helper")
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn require_tests_rejects_comment_blank_and_shrinking_test_edits() {
        let tmp = std::env::temp_dir().join(format!("hawk_substantive_tests_{}", std::process::id()));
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

        // Deleting a test from test_calc.py must not satisfy HAWK001 either.
        fs::write(
            tmp.join("tests/test_calc.py"),
            "from src.calc import add\n\ndef test_add():\n    assert add(1, 2) == 3\n",
        )
        .unwrap();
        let shrunk = run_checks(&opts, &cfg, &registry).unwrap();
        let shrunk_files: Vec<&str> = shrunk.findings.iter().map(|f| f.file.as_str()).collect();
        assert_eq!(shrunk_files, vec!["src/calc.py", "src/inline.rs"]);

        // Comment-only newly added test file must not satisfy HAWK001 either.
        fs::write(
            tmp.join("tests/test_calc.py"),
            "from src.calc import add\n\ndef test_add():\n    assert add(1, 2) == 3\n\ndef test_zero():\n    assert add(0, 0) == 0\n",
        )
        .unwrap();
        fs::write(tmp.join("tests/test_blank.py"), "# placeholder\n\n").unwrap();
        let blank_added = run_checks(&opts, &cfg, &registry).unwrap();
        let blank_files: Vec<&str> = blank_added.findings.iter().map(|f| f.file.as_str()).collect();
        assert_eq!(blank_files, vec!["src/calc.py", "src/inline.rs"]);

        // Adding a real test clears HAWK001 for src/calc.py while src/inline.rs stays flagged.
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
}
