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
            std::env::temp_dir().join(format!("hawk_slop_{}_{}_{}", name, std::process::id(), id));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        run_git(&dir, &["init", "-q"]);
        run_git(&dir, &["config", "user.email", "test@hawk.dev"]);
        run_git(&dir, &["config", "user.name", "Hawk Test"]);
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

fn hawk_json(dir: &Path, args: &[&str]) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_hawk"))
        .current_dir(dir)
        .arg("check")
        .arg("--format")
        .arg("json")
        .args(args)
        .output()
        .expect("hawk");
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

    let report = hawk_json(
        &repo.dir,
        &[
            "--only",
            "type-escape,swallowed-errors,over-mocking,unvalidated-parse,strictness-weakening",
        ],
    );
    let found = codes(&report);
    assert!(found.contains(&"HAWK020".into()), "{found:?}");
    assert!(found.contains(&"HAWK021".into()), "{found:?}");
    assert!(found.contains(&"HAWK022".into()), "{found:?}");
    assert!(found.contains(&"HAWK024".into()), "{found:?}");
    assert!(found.contains(&"HAWK025".into()), "{found:?}");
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

    let report = hawk_json(
        &repo.dir,
        &["--only", "type-escape,swallowed-errors,unvalidated-parse"],
    );
    let found = codes(&report);
    assert!(
        !found
            .iter()
            .any(|c| c == "HAWK020" || c == "HAWK021" || c == "HAWK025"),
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

    let default_report = hawk_json(&repo.dir, &[]);
    assert!(
        !codes(&default_report).contains(&"HAWK023".into()),
        "diff-size must stay off by default"
    );

    repo.write(
        ".hawk.toml",
        "[checks]\ndiff_size = true\nmax_diff_lines = 10\n",
    );
    let flagged = hawk_json(&repo.dir, &["--only", "diff-size"]);
    assert!(codes(&flagged).contains(&"HAWK023".into()), "{flagged:?}");
}
