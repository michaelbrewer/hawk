use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempRepo {
    dir: PathBuf,
}

impl TempRepo {
    fn new(name: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("keenrule_slop_{}_{}_{}", name, std::process::id(), id));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        run_git(&dir, &["init", "-q"]);
        run_git(&dir, &["config", "user.email", "test@keenrule.dev"]);
        run_git(&dir, &["config", "user.name", "Keenrule Test"]);
        Self { dir }
    }

    fn write(&self, rel: &str, content: &str) {
        let p = self.dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }

    fn commit(&self, msg: &str) {
        run_git(&self.dir, &["add", "-A"]);
        run_git(&self.dir, &["commit", "-q", "-m", msg]);
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn run_git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(dir)
        .args(args)
        .status()
        .expect("git must be installed");
    assert!(status.success(), "git {:?} failed", args);
}

fn keenrule_json(dir: &Path, args: &[&str]) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_keenrule"))
        .current_dir(dir)
        .arg("check")
        .arg("--format")
        .arg("json")
        .args(args)
        .output()
        .expect("keenrule");
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON: {e}\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn codes(report: &serde_json::Value) -> Vec<String> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["code"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn slop_checks_flag_new_escape_swallow_mock_and_parse() {
    let repo = TempRepo::new("hits");
    repo.write("src/app.ts", "export const n = 1;\n");
    repo.write(
        "src/app.test.ts",
        "test('n', () => { expect(1).toBe(1); });\n",
    );
    repo.write(
        "tsconfig.json",
        "{\n  \"compilerOptions\": { \"strict\": true, \"noImplicitAny\": true }\n}\n",
    );
    repo.commit("init");

    repo.write(
        "src/app.ts",
        "export const n = 1;\nexport function load(raw: string) {\n  try {\n    return JSON.parse(raw) as { id: string };\n  } catch (e) {}\n}\nconst loose = n as any;\n",
    );
    repo.write(
        "src/app.test.ts",
        "jest.mock('./app');\ntest('n', () => { expect(1).toBe(1); });\n",
    );
    repo.write(
        "tsconfig.json",
        "{\n  \"compilerOptions\": { \"strict\": false, \"noImplicitAny\": true }\n}\n",
    );

    let report = keenrule_json(
        &repo.dir,
        &[
            "--only",
            "type-escape,swallowed-errors,over-mocking,unvalidated-parse,strictness-weakening",
        ],
    );
    let found = codes(&report);
    assert!(found.contains(&"KEEN020".into()), "{found:?}");
    assert!(found.contains(&"KEEN021".into()), "{found:?}");
    assert!(found.contains(&"KEEN022".into()), "{found:?}");
    assert!(found.contains(&"KEEN024".into()), "{found:?}");
    assert!(found.contains(&"KEEN025".into()), "{found:?}");
    assert_eq!(report["passed"], true, "heuristic findings stay warnings");
}

#[test]
fn slop_checks_respect_explanations_and_skip_python_suppressions() {
    let repo = TempRepo::new("clean");
    repo.write("app.py", "def f():\n    return 1\n");
    repo.write("src/app.ts", "export const n = 1;\n");
    repo.commit("init");

    repo.write(
        "app.py",
        "def f():\n    try:\n        return 1\n    except Exception:\n        # cache miss is retried by the caller\n        pass\n    x = foo()  # type: ignore\n",
    );
    repo.write(
        "src/app.ts",
        "export const n = 1;\ntry { work(); } catch (e) {\n  // best-effort cleanup after the caller recorded the failure\n}\nconst raw = JSON.parse(text) as unknown;\n",
    );

    let report = keenrule_json(
        &repo.dir,
        &["--only", "type-escape,swallowed-errors,unvalidated-parse"],
    );
    let found = codes(&report);
    assert!(
        !found
            .iter()
            .any(|c| c == "KEEN020" || c == "KEEN021" || c == "KEEN025"),
        "{found:?} {:?}",
        report["findings"]
    );
}

#[test]
fn diff_size_is_opt_in() {
    let repo = TempRepo::new("size");
    repo.write("src/a.ts", "export const n = 1;\n");
    repo.commit("init");
    repo.write("src/a.ts", &"export const n = 1;\n".repeat(50));

    let default_report = keenrule_json(&repo.dir, &[]);
    assert!(
        !codes(&default_report).contains(&"KEEN023".into()),
        "diff-size must stay off by default"
    );

    repo.write(
        ".keenrule.toml",
        "[checks]\ndiff_size = true\nmax_diff_lines = 10\n",
    );
    let flagged = keenrule_json(&repo.dir, &["--only", "diff-size"]);
    assert!(codes(&flagged).contains(&"KEEN023".into()), "{flagged:?}");
}

#[test]
fn diff_size_on_pr_branch_does_not_double_count() {
    let repo = TempRepo::new("pr_diff_size");
    repo.write(
        ".keenrule.toml",
        "[checks]\ndiff_size = true\nmax_diff_lines = 800\n",
    );
    repo.write("src/base.ts", "export const base = 1;\n");
    repo.commit("init");
    run_git(&repo.dir, &["branch", "-M", "main"]);
    run_git(&repo.dir, &["checkout", "-q", "-b", "feature"]);

    let lines_450: String = (0..450)
        .map(|i| format!("export const v{i} = {i};\n"))
        .collect();
    repo.write("src/feature.ts", &lines_450);
    repo.commit("add 450 lines");

    let under = keenrule_json(&repo.dir, &["--base", "main", "--only", "diff-size"]);
    assert!(
        !codes(&under).contains(&"KEEN023".into()),
        "450-line branch diff must not be double-counted past 800: {under:?}"
    );

    let lines_850: String = (0..850)
        .map(|i| format!("export const v{i} = {i};\n"))
        .collect();
    repo.write("src/feature.ts", &lines_850);
    repo.commit("grow to 850 lines");

    let over = keenrule_json(&repo.dir, &["--base", "main", "--only", "diff-size"]);
    assert!(
        codes(&over).contains(&"KEEN023".into()),
        "850-line branch diff must trigger KEEN023: {over:?}"
    );
}

#[test]
fn deletion_only_diff_ignores_preexisting_type_escape() {
    let repo = TempRepo::new("deletion_only");
    repo.write(
        "src/app.ts",
        "export const legacy = (1 as any);\nexport const obsolete = 2;\n",
    );
    repo.commit("init");

    repo.write("src/app.ts", "export const legacy = (1 as any);\n");
    let report = keenrule_json(&repo.dir, &["--only", "type-escape"]);
    assert!(
        !codes(&report).contains(&"KEEN020".into()),
        "deletion-only diff must not flag preexisting type escape: {report:?}"
    );
}

#[test]
fn tamper_catches_raised_max_diff_lines_and_removed_slop_error_policy() {
    let repo = TempRepo::new("slop_tamper");
    repo.write(
        ".keenrule.toml",
        "[checks]\ndiff_size = true\nmax_diff_lines = 200\n\n[policy.rules]\nKEEN020 = \"error\"\n",
    );
    repo.write("src/app.ts", "export const n = 1;\n");
    repo.commit("init");

    // Resetting max_diff_lines to 0 (default 800) and deleting KEEN020 = "error" must both fire KEEN010.
    repo.write(
        ".keenrule.toml",
        "[checks]\ndiff_size = true\nmax_diff_lines = 0\n",
    );
    let zero_report = keenrule_json(&repo.dir, &["--only", "tamper-detection"]);
    assert_eq!(zero_report["passed"], false, "{zero_report:?}");
    let zero_syms: Vec<&str> = zero_report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["code"] == "KEEN010" && f["severity"] == "error")
        .filter_map(|f| f["symbol"].as_str())
        .collect();
    assert!(
        zero_syms.contains(&"max-diff-lines-raised"),
        "missing max-diff-lines-raised: {zero_syms:?}"
    );
    assert!(
        zero_syms.contains(&"policy-downgrade:KEEN020"),
        "missing policy-downgrade:KEEN020: {zero_syms:?}"
    );

    // Raising max_diff_lines directly to 900 must also fire KEEN010.
    repo.write(
        ".keenrule.toml",
        "[checks]\ndiff_size = true\nmax_diff_lines = 900\n\n[policy.rules]\nKEEN020 = \"error\"\n",
    );
    let raised_report = keenrule_json(&repo.dir, &["--only", "tamper-detection"]);
    assert_eq!(raised_report["passed"], false, "{raised_report:?}");
    let raised_syms: Vec<&str> = raised_report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["code"] == "KEEN010" && f["severity"] == "error")
        .filter_map(|f| f["symbol"].as_str())
        .collect();
    assert!(
        raised_syms.contains(&"max-diff-lines-raised"),
        "missing max-diff-lines-raised: {raised_syms:?}"
    );
}

#[test]
fn same_pr_keenrule_ignore_cannot_hide_error_promoted_keen020() {
    let repo = TempRepo::new("ignore_promoted_keen020");
    repo.write(".keenrule.toml", "[policy.rules]\nKEEN020 = \"error\"\n");
    repo.write("src/app.ts", "export const n = 1;\n");
    repo.commit("init");

    repo.write(
        "src/app.ts",
        "export const n = 1;\nexport const loose = n as any; // keenrule:ignore\n",
    );
    let report = keenrule_json(&repo.dir, &["--only", "type-escape"]);
    assert_eq!(
        report["passed"], false,
        "same-PR keenrule:ignore must not hide error-promoted KEEN020: {report:?}"
    );
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "KEEN020" && f["severity"] == "error"),
        "expected KEEN020 error finding: {report:?}"
    );
}

#[test]
fn type_escape_skips_test_and_type_test_files_in_diff() {
    let repo = TempRepo::new("type_escape_tests");
    repo.write("src/app.ts", "export const n = 1;\n");
    repo.write(
        "src/app.test.ts",
        "test('n', () => { expect(1).toBe(1); });\n",
    );
    repo.write("src/types.test-d.ts", "export type T = number;\n");
    repo.commit("init");

    repo.write(
        "src/app.ts",
        "export const n = 1;\nexport const loose = n as any;\n",
    );
    repo.write(
        "src/app.test.ts",
        "test('n', () => { expect(1 as any).toBe(1); });\n",
    );
    repo.write(
        "src/types.test-d.ts",
        "export type T = number;\nconst loose = 1 as any;\n",
    );

    let report = keenrule_json(&repo.dir, &["--only", "type-escape"]);
    let findings = report["findings"].as_array().unwrap();
    let keen020_files: Vec<&str> = findings
        .iter()
        .filter(|f| f["code"] == "KEEN020")
        .map(|f| f["file"].as_str().unwrap())
        .collect();
    assert_eq!(keen020_files, vec!["src/app.ts"], "{findings:?}");
}
