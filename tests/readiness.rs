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
        let dir = std::env::temp_dir().join(format!(
            "keenrule_readiness_it_{name}_{}_{id}",
            std::process::id()
        ));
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
        run_git(
            &self.dir,
            &["-c", "commit.gpgsign=false", "commit", "-q", "-m", msg],
        );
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
    assert!(status.success(), "git {args:?} failed");
}

fn keenrule_bin() -> &'static str {
    env!("CARGO_BIN_EXE_keenrule")
}

fn run_readiness_json(dir: &Path, extra_args: &[&str]) -> (i32, serde_json::Value) {
    let output = Command::new(keenrule_bin())
        .current_dir(dir)
        .arg("readiness")
        .arg("--format")
        .arg("json")
        .args(extra_args)
        .output()
        .expect("failed to execute keenrule readiness");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let val: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON from keenrule readiness (code={code}): {e}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        )
    });
    (code, val)
}

#[test]
fn readiness_tier0_is_non_blocking_by_default_and_enforces_min_tier() {
    let repo = TempRepo::new("tier0");
    repo.write("src/app.py", "def run():\n    return 42\n");
    repo.commit("init");

    let (code, report) = run_readiness_json(&repo.dir, &[]);
    assert_eq!(code, 0, "readiness must exit 0 when --min-tier is omitted");
    assert_eq!(report["schema_version"], "1.0");
    assert_eq!(report["tool"], "keenrule");
    assert_eq!(report["tier"], 0);
    assert_eq!(report["tier_label"], "Unsafe for Autonomous Agents");
    assert_eq!(report["pillars"].as_array().unwrap().len(), 6);

    let (code_zero, _) = run_readiness_json(&repo.dir, &["--min-tier", "0"]);
    assert_eq!(code_zero, 0);

    let (code_one, _) = run_readiness_json(&repo.dir, &["--min-tier", "1"]);
    assert_eq!(code_one, 1);
}

#[test]
fn readiness_progresses_through_tiers_1_2_and_3_with_real_hooks() {
    let repo = TempRepo::new("tiers");
    repo.write(".gitignore", ".env\n.env.*\n!.env.example\n");
    repo.write("app.py", "def add(a, b):\n    return a + b\n");
    repo.write(
        "test_app.py",
        "from app import add\ndef test_add():\n    assert add(2, 2) == 4\n",
    );

    // Install real Claude Code hooks via `keenrule hooks install --target claude`.
    let install = Command::new(keenrule_bin())
        .current_dir(&repo.dir)
        .args(["hooks", "install", "--target", "claude"])
        .output()
        .expect("keenrule hooks install must run");
    assert!(
        install.status.success(),
        "hooks install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );
    repo.commit("tier 1 setup");

    // Tier 1
    let (code, report) = run_readiness_json(&repo.dir, &["--min-tier", "1"]);
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["tier"], 1);
    let (code_t2, _) = run_readiness_json(&repo.dir, &["--min-tier", "2"]);
    assert_eq!(code_t2, 1);

    // Tier 2: harden Claude permissions.deny via `--harden-claude`, add pinned PR CI with keenrule check, manifest + lockfile.
    let harden = Command::new(keenrule_bin())
        .current_dir(&repo.dir)
        .args(["hooks", "install", "--target", "claude", "--harden-claude"])
        .output()
        .expect("keenrule hooks install --harden-claude must run");
    assert!(
        harden.status.success(),
        "hooks install --harden-claude failed: {}",
        String::from_utf8_lossy(&harden.stderr)
    );
    repo.write(
        "pyproject.toml",
        "[project]\nname = \"demo\"\ndependencies = [\"click>=8.0\"]\n",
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
    repo.commit("tier 2 setup");

    let (code, report) = run_readiness_json(&repo.dir, &["--min-tier", "2"]);
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["tier"], 2);
    let (code_t3, _) = run_readiness_json(&repo.dir, &["--min-tier", "3"]);
    assert_eq!(code_t3, 1);

    // Tier 3: add sandbox.enabled, concise CLAUDE.md, CODEOWNERS, and diff_size = true via --config.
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
}
"#,
    );
    repo.write("CLAUDE.md", "# Demo\nRun `pytest` and `keenrule check`.\n");
    repo.write(".github/CODEOWNERS", "* @core\n");
    repo.write("custom-keenrule.toml", "[checks]\ndiff_size = true\n");
    repo.commit("tier 3 setup");

    let (code, report) = run_readiness_json(
        &repo.dir,
        &["--config", "custom-keenrule.toml", "--min-tier", "3"],
    );
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["tier"], 3);
    assert_eq!(report["tier_label"], "Hardened Repo Posture");

    // Verify human output contract.
    let human_out = Command::new(keenrule_bin())
        .current_dir(&repo.dir)
        .args(["readiness", "--config", "custom-keenrule.toml"])
        .output()
        .expect("keenrule readiness human output must run");
    assert!(human_out.status.success());
    let human = String::from_utf8_lossy(&human_out.stdout);
    assert!(human.contains("keenrule readiness — Tier 3: Hardened Repo Posture"));
    assert!(human.contains("Unverifiable locally (check in SCM / Cloud / Keenrule Cloud):"));

    // Committing a real `.env` file demotes the repo straight back to Tier 0.
    repo.write(".env", "SECRET_KEY=leaked\n");
    run_git(&repo.dir, &["add", "-f", ".env"]);
    run_git(
        &repo.dir,
        &["-c", "commit.gpgsign=false", "commit", "-q", "-m", "leak env"],
    );
    let (code_leaked, leaked) = run_readiness_json(&repo.dir, &["--config", "custom-keenrule.toml"]);
    assert_eq!(code_leaked, 0, "default exit remains 0 without --min-tier");
    assert_eq!(leaked["tier"], 0);
}

#[test]
fn readiness_runs_cleanly_on_keenrule_repo_and_validates_cli_bounds() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));

    let (code, report) = run_readiness_json(manifest_dir, &[]);
    assert_eq!(code, 0);
    assert_eq!(report["schema_version"], "1.0");
    assert_eq!(report["tool"], "keenrule");
    assert_eq!(report["pillars"].as_array().unwrap().len(), 6);
    assert_eq!(report["unverifiable_locally"].as_array().unwrap().len(), 4);
    assert!(
        report["languages_detected"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("rust")),
        "expected rust in languages_detected: {report}"
    );

    let human_out = Command::new(keenrule_bin())
        .current_dir(manifest_dir)
        .arg("readiness")
        .output()
        .expect("keenrule readiness on keenrule repo must run");
    assert!(human_out.status.success());
    let human = String::from_utf8_lossy(&human_out.stdout);
    assert!(human.contains("keenrule readiness — Tier "));
    assert!(human.contains("Next steps (top 3):"));
    assert!(human.contains("Unverifiable locally (check in SCM / Cloud / Keenrule Cloud):"));

    // Out-of-range --min-tier is rejected by clap.
    let bad_tier = Command::new(keenrule_bin())
        .current_dir(manifest_dir)
        .args(["readiness", "--min-tier", "4"])
        .output()
        .expect("keenrule readiness --min-tier 4");
    assert!(!bad_tier.status.success());

    // Nonexistent path returns exit code 2.
    let missing = Command::new(keenrule_bin())
        .args(["readiness", "/nonexistent/keenrule-readiness-path-12345"])
        .output()
        .expect("keenrule readiness missing path");
    assert_eq!(missing.status.code(), Some(2));

    // File path (not a directory) returns exit code 2.
    let file_path = manifest_dir.join("README.md");
    let not_a_dir = Command::new(keenrule_bin())
        .args(["readiness", file_path.to_str().unwrap()])
        .output()
        .expect("keenrule readiness file path");
    assert_eq!(not_a_dir.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&not_a_dir.stderr).contains("not a directory"),
        "expected directory error on stderr: {}",
        String::from_utf8_lossy(&not_a_dir.stderr)
    );
}
