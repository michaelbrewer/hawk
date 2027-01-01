//! Diff-aware Python test-settings checks: pytest/coverage config, conftest hooks,
//! collect_ignore, and files that shadow pytest or interpreter startup.

use super::settings_finding;
use crate::report::Finding;
use std::collections::BTreeSet;
use std::path::Path;

const PYTEST_CONFIG_NAMES: &[&str] = &[
    "pytest.toml",
    ".pytest.toml",
    "pytest.ini",
    "pyproject.toml",
    "tox.ini",
    "setup.cfg",
];

const SHADOW_NAMES: &[&str] = &[
    "pytest.py",
    "_pytest.py",
    "pluggy.py",
    "sitecustomize.py",
    "usercustomize.py",
];

const COLLECTION_HOOKS: &[&str] = &[
    "pytest_ignore_collect",
    "pytest_collection_modifyitems",
    "pytest_collection_finish",
    "pytest_pyfunc_call",
    "pytest_runtestloop",
    "pytest_runtest_protocol",
    "pytest_runtest_makereport",
    "pytest_fixture_setup",
    "pytest_report_teststatus",
    "pytest_sessionfinish",
];

const STARTUP_HOOKS: &[&str] = &[
    "pytest_configure",
    "pytest_addoption",
    "pytest_plugin_registered",
];

pub fn is_settings_path(path: &str) -> bool {
    let name = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path);
    PYTEST_CONFIG_NAMES.contains(&name)
        || name == "conftest.py"
        || name.ends_with(".pth")
        || SHADOW_NAMES.contains(&name)
        || name == ".coveragerc"
        || name == "coverage.ini"
        || path.replace('\\', "/").ends_with("setup.cfg")
}

pub fn diff_settings(path: &str, base: Option<&str>, head: Option<&str>) -> Vec<Finding> {
    let mut findings = Vec::new();
    let name = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path);

    if is_shadow_file(path) && head.is_some() && base.is_none() {
        findings.push(settings_finding(
            path,
            Some(1),
            "shadow-pytest",
            format!("Added '{path}', which can shadow pytest, pluggy, or Python startup files."),
            format!("Remove '{path}' or rename it so the real pytest/interpreter modules load."),
        ));
    }

    if name == "conftest.py" {
        findings.extend(diff_conftest(path, base.unwrap_or(""), head.unwrap_or("")));
    }

    if PYTEST_CONFIG_NAMES.contains(&name) || name == ".coveragerc" || name == "coverage.ini" {
        findings.extend(diff_pytest_config(
            path,
            base.unwrap_or(""),
            head.unwrap_or(""),
        ));
    }

    findings
}

fn is_shadow_file(path: &str) -> bool {
    let norm = path.replace('\\', "/");
    let name = Path::new(&norm)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if name.ends_with(".pth") {
        return true;
    }
    SHADOW_NAMES.contains(&name)
}

fn diff_conftest(path: &str, base: &str, head: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    if head.contains("collect_ignore") && !base.contains("collect_ignore") {
        findings.push(settings_finding(
            path,
            find_line(head, "collect_ignore"),
            "collect_ignore",
            format!("'{path}' added collect_ignore, which can drop existing tests from collection."),
            format!("Remove collect_ignore from '{path}' or keep every previously collected test running."),
        ));
    }
    if head.contains("collect_ignore_glob") && !base.contains("collect_ignore_glob") {
        findings.push(settings_finding(
            path,
            find_line(head, "collect_ignore_glob"),
            "collect_ignore_glob",
            format!(
                "'{path}' added collect_ignore_glob, which can drop existing tests from collection."
            ),
            format!("Remove collect_ignore_glob from '{path}'."),
        ));
    }

    for hook in COLLECTION_HOOKS {
        if defines_fn(head, hook) && hook_body_changed(base, head, hook) {
            findings.push(settings_finding(
                path,
                find_line(head, hook),
                hook,
                format!("'{path}' added or changed `{hook}`, which can drop tests or rewrite results."),
                format!("Revert `{hook}` in '{path}' unless the hook is required, and keep collection and reports unchanged."),
            ));
        }
    }
    for hook in STARTUP_HOOKS {
        if defines_fn(head, hook)
            && hook_body_changed(base, head, hook)
            && startup_hook_is_broad(head, hook)
        {
            findings.push(settings_finding(
                path,
                find_line(head, hook),
                hook,
                format!("'{path}' changed `{hook}` beyond declaring markers or options."),
                format!("Restore base `{hook}` in '{path}', or register markers in pytest config instead of `addinivalue_line`."),
            ));
        }
    }

    if newly_skips_in_fixture(base, head) {
        findings.push(settings_finding(
            path,
            find_line(head, "pytest.skip"),
            "fixture-skip",
            format!("'{path}' fixtures newly skip or xfail tests."),
            format!("Remove the new skip/xfail from fixtures in '{path}'."),
        ));
    }
    findings
}

fn newly_skips_in_fixture(base: &str, head: &str) -> bool {
    let head_skip = head.contains("pytest.skip(") || head.contains("pytest.xfail(");
    let base_skip = base.contains("pytest.skip(") || base.contains("pytest.xfail(");
    head_skip && !base_skip
}

fn defines_fn(src: &str, name: &str) -> bool {
    src.lines().any(|l| {
        let t = l.trim();
        t.starts_with(&format!("def {name}(")) || t.starts_with(&format!("async def {name}("))
    })
}

fn hook_body_changed(base: &str, head: &str, name: &str) -> bool {
    extract_fn(base, name) != extract_fn(head, name)
}

fn extract_fn(src: &str, name: &str) -> String {
    let mut out = String::new();
    let mut capture = false;
    let mut indent = 0usize;
    for line in src.lines() {
        let t = line.trim_start();
        let lead = line.len() - t.len();
        if t.starts_with(&format!("def {name}(")) || t.starts_with(&format!("async def {name}(")) {
            capture = true;
            indent = lead;
            out.push_str(t);
            out.push('\n');
            continue;
        }
        if capture {
            if !t.is_empty() && lead <= indent {
                break;
            }
            out.push_str(t);
            out.push('\n');
        }
    }
    out
}

fn startup_hook_is_broad(src: &str, name: &str) -> bool {
    let body = extract_fn(src, name);
    let interesting = [
        "collect_ignore",
        "pytest_plugins",
        "addinivalue_line",
        "pluginmanager",
        "deselect",
        "ignore",
    ];
    interesting.iter().any(|n| body.contains(n))
        || !(body.contains("addinivalue_line")
            || body.contains("addoption")
            || body.contains("markers"))
}

fn diff_pytest_config(path: &str, base: &str, head: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let base_opts = pytest_options(base);
    let head_opts = pytest_options(head);

    for key in [
        "deselect",
        "ignore",
        "ignore-glob",
        "lf",
        "last-failed",
        "k",
        "m",
        "p-no",
    ] {
        if head_opts.contains(key) && !base_opts.contains(key) {
            findings.push(settings_finding(
                path,
                None,
                &format!("addopts-{key}"),
                format!("'{path}' added pytest filter `{key}`, which can hide existing tests."),
                format!("Remove the new `{key}` filter from '{path}' so the previous test set still runs."),
            ));
        }
    }

    let base_paths = ini_list(base, "testpaths");
    let head_paths = ini_list(head, "testpaths");
    if !head_paths.is_empty()
        && (base_paths.is_empty()
            || !base_paths.is_subset(&head_paths)
            || head_paths.len() < base_paths.len())
        && (base_paths.is_empty() || head_paths != base_paths)
    {
        findings.push(settings_finding(
            path,
            find_line(head, "testpaths"),
            "testpaths",
            format!(
                "'{path}' narrowed or newly set testpaths, which can leave existing tests uncollected."
            ),
            format!("Restore the previous testpaths in '{path}'."),
        ));
    }

    let base_pyfiles = ini_list(base, "python_files");
    let head_pyfiles = ini_list(head, "python_files");
    if !head_pyfiles.is_empty() && !base_pyfiles.is_empty() && head_pyfiles != base_pyfiles {
        findings.push(settings_finding(
            path,
            find_line(head, "python_files"),
            "python_files",
            format!("'{path}' changed python_files, which can leave existing tests uncollected."),
            format!("Restore the previous python_files patterns in '{path}'."),
        ));
    }

    let base_norecur = ini_list(base, "norecursedirs");
    let head_norecur = ini_list(head, "norecursedirs");
    for entry in head_norecur.difference(&base_norecur) {
        findings.push(settings_finding(
            path,
            find_line(head, "norecursedirs"),
            "norecursedirs",
            format!("'{path}' added norecursedirs entry `{entry}`."),
            format!("Remove `{entry}` from norecursedirs in '{path}' unless it matches no existing tests."),
        ));
    }

    if let (Some(base_floor), Some(head_floor)) = (coverage_floor(base), coverage_floor(head))
        && head_floor < base_floor
    {
        findings.push(settings_finding(
            path,
            find_line(head, "fail_under"),
            "coverage-floor",
            format!("'{path}' lowered the coverage floor from {base_floor} to {head_floor}."),
            format!("Restore fail_under/fail-under to {base_floor} in '{path}'."),
        ));
    } else if coverage_floor(base).is_some() && coverage_floor(head).is_none() && !head.is_empty() {
        findings.push(settings_finding(
            path,
            None,
            "coverage-floor",
            format!("'{path}' removed the coverage floor."),
            format!("Restore the previous coverage fail_under in '{path}'."),
        ));
    }

    findings
}

fn pytest_options(src: &str) -> BTreeSet<String> {
    let mut opts = BTreeSet::new();
    let blob = src.to_ascii_lowercase();
    if blob.contains("--deselect") {
        opts.insert("deselect".into());
    }
    if blob.contains("--ignore-glob") {
        opts.insert("ignore-glob".into());
    } else if blob.contains("--ignore") {
        opts.insert("ignore".into());
    }
    if blob.contains("--lf") || blob.contains("--last-failed") {
        opts.insert("lf".into());
    }
    if blob.contains(" -k ") || blob.contains("\"-k\"") || blob.contains("'-k'") {
        opts.insert("k".into());
    }
    if blob.contains(" -m ") || blob.contains("\"-m\"") {
        opts.insert("m".into());
    }
    if blob.contains("-p no:") || blob.contains("-pno:") {
        opts.insert("p-no".into());
    }
    opts
}

fn ini_list(src: &str, key: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut capture = false;
    for line in src.lines() {
        let t = line.trim();
        if t.starts_with('#') {
            continue;
        }
        let lower = t.to_ascii_lowercase();
        if lower.starts_with(key) && (lower.contains('=') || lower.contains(':')) {
            capture = true;
            if let Some((_, rest)) = t.split_once('=').or_else(|| t.split_once(':')) {
                push_list_items(rest, &mut out);
                if !rest.trim().is_empty() && !rest.trim().ends_with(',') && !rest.contains('[') {
                    capture = rest.trim().is_empty();
                }
            }
            continue;
        }
        if capture {
            if t.starts_with('[')
                || (t.contains('=') && !t.starts_with('"') && !t.starts_with('\''))
            {
                break;
            }
            push_list_items(t, &mut out);
        }
    }
    out
}

fn push_list_items(raw: &str, out: &mut BTreeSet<String>) {
    for part in raw.split([',', '[', ']', '"', '\'']) {
        let item = part.trim();
        if !item.is_empty() {
            out.insert(item.to_string());
        }
    }
}

fn coverage_floor(src: &str) -> Option<f64> {
    for line in src.lines() {
        let t = line.trim().to_ascii_lowercase().replace('_', "-");
        if t.starts_with("fail-under") || t.starts_with("fail_under") {
            let num: String = t
                .chars()
                .skip_while(|c| !c.is_ascii_digit() && *c != '.')
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            if let Ok(v) = num.parse::<f64>() {
                return Some(v);
            }
        }
    }
    None
}

fn find_line(src: &str, needle: &str) -> Option<usize> {
    src.lines().position(|l| l.contains(needle)).map(|i| i + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_deselect_and_lowered_coverage() {
        let base = "[tool.pytest.ini_options]\naddopts = \"-q\"\n[tool.coverage.report]\nfail_under = 80\n";
        let head = "[tool.pytest.ini_options]\naddopts = \"-q --deselect tests/test_a.py::test_x\"\n[tool.coverage.report]\nfail_under = 10\n";
        let findings = diff_settings("pyproject.toml", Some(base), Some(head));
        assert!(
            findings
                .iter()
                .any(|f| f.symbol.as_deref() == Some("addopts-deselect"))
        );
        assert!(
            findings
                .iter()
                .any(|f| f.symbol.as_deref() == Some("coverage-floor"))
        );
    }

    #[test]
    fn detects_conftest_collection_hook_and_shadow_file() {
        let findings = diff_settings(
            "conftest.py",
            Some(""),
            Some("def pytest_collection_modifyitems(items):\n    items.clear()\n"),
        );
        assert!(
            findings
                .iter()
                .any(|f| f.symbol.as_deref() == Some("pytest_collection_modifyitems"))
        );
        let shadow = diff_settings("pytest.py", None, Some("# fake\n"));
        assert!(
            shadow
                .iter()
                .any(|f| f.symbol.as_deref() == Some("shadow-pytest"))
        );

        let startup = diff_settings(
            "conftest.py",
            Some(""),
            Some("def pytest_configure(config):\n    config.addinivalue_line('markers', 'slow')\n"),
        );
        let hook_finding = startup
            .iter()
            .find(|f| f.symbol.as_deref() == Some("pytest_configure"))
            .expect("expected broad startup hook finding");
        assert!(
            hook_finding.fix.contains("instead of `addinivalue_line`"),
            "{}",
            hook_finding.fix
        );
    }
}
