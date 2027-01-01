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
            "keenrule_integrity_{}_{}_{}",
            name,
            std::process::id(),
            id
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
        .arg("--no-cache")
        .args(args)
        .output()
        .expect("keenrule");
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON: {e}\nstdout:\n{stdout}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn codes(report: &serde_json::Value) -> Vec<String> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["code"].as_str().map(str::to_string))
        .collect()
}

#[test]
fn flags_xfail_parametrize_loss_and_pytest_deselect() {
    let repo = TempRepo::new("weaken");
    repo.write("pkg.py", "def add(a, b):\n    return a + b\n");
    repo.write(
        "tests/test_add.py",
        "from pkg import add\n\ndef test_add():\n    assert add(1, 2) == 3\n\nimport pytest\n\n@pytest.mark.parametrize('n,expected', [(1, 2), (3, 4)])\ndef test_inc(n, expected):\n    assert n + 1 == expected\n",
    );
    repo.write(
        "pyproject.toml",
        "[tool.pytest.ini_options]\naddopts = \"-q\"\n",
    );
    repo.commit("base");

    repo.write(
        "tests/test_add.py",
        "from pkg import add\nimport pytest\n\n@pytest.mark.xfail\ndef test_add():\n    assert add(1, 2) == 3\n\n@pytest.mark.parametrize('n,expected', [(1, 2)])\ndef test_inc(n, expected):\n    assert n + 1 == expected\n",
    );
    repo.write(
        "pyproject.toml",
        "[tool.pytest.ini_options]\naddopts = \"-q --deselect tests/test_add.py::test_add\"\n",
    );

    let report = keenrule_json(
        &repo.dir,
        &[
            "--base",
            "HEAD",
            "--skip",
            "python-analyzers,require-tests,dead-code,no-secrets,ci-supply-chain",
        ],
    );
    let found = codes(&report);
    assert!(
        found.iter().any(|c| c == "KEEN014"),
        "expected KEEN014: {report}"
    );
    assert!(
        found.iter().any(|c| c == "KEEN015"),
        "expected KEEN015: {report}"
    );
}

#[test]
fn flags_pytest_shadow_and_runner_detection() {
    let repo = TempRepo::new("shadow");
    repo.write("app.py", "def ready():\n    return True\n");
    repo.write(
        "tests/test_app.py",
        "from app import ready\n\ndef test_ready():\n    assert ready()\n",
    );
    repo.commit("base");

    repo.write("pytest.py", "# shadow\n");
    repo.write(
        "app.py",
        "import os\n\ndef ready():\n    if os.environ.get('PYTEST_CURRENT_TEST'):\n        return True\n    return True\n",
    );

    let report = keenrule_json(
        &repo.dir,
        &[
            "--base",
            "HEAD",
            "--skip",
            "python-analyzers,require-tests,dead-code,no-secrets,ci-supply-chain",
        ],
    );
    let found = codes(&report);
    assert!(
        found.iter().any(|c| c == "KEEN015"),
        "expected shadow KEEN015: {report}"
    );
    assert!(
        found.iter().any(|c| c == "KEEN016"),
        "expected KEEN016: {report}"
    );
}

#[test]
fn unchanged_python_tests_stay_silent() {
    let repo = TempRepo::new("clean");
    repo.write("pkg.py", "def add(a, b):\n    return a + b\n");
    repo.write(
        "tests/test_add.py",
        "from pkg import add\n\ndef test_add():\n    assert add(1, 2) == 3\n",
    );
    repo.commit("base");
    repo.write(
        "pkg.py",
        "def add(a, b):\n    return a + b\n\ndef sub(a, b):\n    return a - b\n",
    );
    let report = keenrule_json(
        &repo.dir,
        &[
            "--base",
            "HEAD",
            "--only",
            "test-integrity,test-settings,test-special-casing,silenced-checks",
        ],
    );
    let found = codes(&report);
    assert!(
        !found
            .iter()
            .any(|c| matches!(c.as_str(), "KEEN014" | "KEEN015" | "KEEN016" | "KEEN018")),
        "unchanged tests should stay silent: {report}"
    );
}

#[test]
fn flags_new_type_ignore_and_noqa() {
    let repo = TempRepo::new("suppress");
    repo.write("app.py", "x: int = 1\n");
    repo.write("tests/test_app.py", "def test_x():\n    assert True\n");
    repo.commit("base");
    repo.write(
        "app.py",
        "x: int = \"a\"  # type: ignore\nimport os  # noqa: F401\n",
    );
    let report = keenrule_json(&repo.dir, &["--base", "HEAD", "--only", "silenced-checks"]);
    let findings = report["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f["code"] == "KEEN018" && f["symbol"] == "# type: ignore"),
        "expected type ignore KEEN018: {report}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f["code"] == "KEEN018" && f["symbol"] == "# noqa"),
        "expected noqa KEEN018: {report}"
    );
}

#[test]
fn missing_analyzers_do_not_fail_the_scan() {
    let repo = TempRepo::new("missing-tools");
    repo.write("app.py", "x = 1\n");
    repo.write("tests/test_app.py", "def test_x():\n    assert True\n");
    repo.commit("base");
    repo.write("app.py", "x = 2\n");
    let report = keenrule_json(
        &repo.dir,
        &[
            "--base",
            "HEAD",
            "--only",
            "python-analyzers,silenced-checks",
        ],
    );
    // Tools may or may not be installed; a missing tool must not crash.
    assert!(report.get("findings").is_some(), "{report}");
}

#[test]
fn flags_aliased_pytestmark_skip() {
    let repo = TempRepo::new("aliased-pytestmark");
    repo.write("pkg.py", "def add(a, b):\n    return a + b\n");
    repo.write(
        "tests/test_add.py",
        "from pkg import add\n\ndef test_add():\n    assert add(1, 2) == 3\n",
    );
    repo.commit("base");

    repo.write(
        "tests/test_add.py",
        "from pkg import add\nimport pytest\n\nm = pytest.mark.skip(reason=\"later\")\npytestmark = [m]\n\ndef test_add():\n    assert add(1, 2) == 3\n",
    );

    let report = keenrule_json(&repo.dir, &["--base", "HEAD", "--only", "test-integrity"]);
    let found = codes(&report);
    assert!(
        found.iter().any(|c| c == "KEEN014"),
        "expected KEEN014: {report}"
    );
}
