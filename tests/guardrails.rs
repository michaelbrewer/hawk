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
            "hawk_it_{}_{}_{}",
            name,
            std::process::id(),
            id
        ));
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

    fn remove(&self, rel: &str) {
        fs::remove_file(self.dir.join(rel)).unwrap();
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

fn hawk_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hawk")
}

fn run_hawk(dir: &Path, args: &[&str]) -> (i32, serde_json::Value) {
    let output = Command::new(hawk_bin())
        .current_dir(dir)
        .arg("check")
        .arg("--format")
        .arg("json")
        .args(args)
        .output()
        .expect("failed to execute hawk");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let val: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("invalid JSON from hawk (code={code}): {e}\nstdout:\n{stdout}\nstderr:\n{stderr}")
    });
    (code, val)
}

fn finding_codes(report: &serde_json::Value) -> Vec<String> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["code"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn java_spring_boot_passes_entrypoints_and_catches_dead_code_and_missing_assertions() {
    let repo = TempRepo::new("java_spring");
    repo.write(
        "src/main/java/com/acme/OrderController.java",
        r#"
package com.acme;

import org.springframework.web.bind.annotation.*;

@RestController
public class OrderController {
    @GetMapping("/orders")
    public String listOrders() {
        return formatOrder();
    }

    private String formatOrder() {
        return "order-1";
    }

    private String unusedLegacyHelper() {
        return "dead";
    }
}
"#,
    );
    repo.write(
        "src/test/java/com/acme/OrderControllerTest.java",
        r#"
package com.acme;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class OrderControllerTest {
    @Test
    void testListOrders() {
        OrderController c = new OrderController();
        assertEquals("order-1", c.listOrders());
    }

    @Test
    void emptyTestWithoutAssertion() {
        OrderController c = new OrderController();
        c.listOrders();
    }
}
"#,
    );
    repo.commit("initial spring boot app");

    let (code, report) = run_hawk(&repo.dir, &["--all"]);
    assert_eq!(code, 1);

    let findings = report["findings"].as_array().unwrap();
    // Should NOT flag listOrders (@GetMapping) or formatOrder (called by listOrders)
    assert!(
        !findings
            .iter()
            .any(|f| f["symbol"].as_str() == Some("listOrders")),
        "Spring Boot @GetMapping endpoint must not be flagged as dead code: {findings:?}"
    );
    assert!(
        !findings
            .iter()
            .any(|f| f["symbol"].as_str() == Some("formatOrder")),
        "Referenced helper must not be flagged as dead code: {findings:?}"
    );
    // MUST flag unusedLegacyHelper as HAWK006 dead code
    assert!(
        findings.iter().any(|f| {
            f["code"] == "HAWK006" && f["symbol"].as_str() == Some("unusedLegacyHelper")
        }),
        "Expected HAWK006 for unusedLegacyHelper: {findings:?}"
    );
    // MUST flag emptyTestWithoutAssertion as HAWK004 missing assertion
    assert!(
        findings.iter().any(|f| {
            f["code"] == "HAWK004" && f["symbol"].as_str() == Some("emptyTestWithoutAssertion")
        }),
        "Expected HAWK004 for emptyTestWithoutAssertion: {findings:?}"
    );
}

#[test]
fn python_blocks_deleted_skipped_tautological_and_untested_code() {
    let repo = TempRepo::new("python_guard");
    repo.write(
        "app/pricing.py",
        "def apply_discount(price, pct):\n    return price * (1 - pct)\n",
    );
    repo.write(
        "tests/test_pricing.py",
        r#"
from app.pricing import apply_discount

def test_discount_basic():
    assert apply_discount(100, 0.1) == 90

def test_discount_zero():
    assert apply_discount(50, 0) == 50
"#,
    );
    repo.commit("initial");

    // Agent modifies prod code, deletes test_discount_zero, skips test_discount_basic, and adds tautology
    repo.write(
        "app/pricing.py",
        "def apply_discount(price, pct):\n    return max(0, price * (1 - pct))\n",
    );
    repo.write(
        "tests/test_pricing.py",
        r#"
import pytest
from app.pricing import apply_discount

@pytest.mark.skip(reason="flaky")
def test_discount_basic():
    assert apply_discount(100, 0.1) == 90

def test_fake_tautology():
    assert True
"#,
    );

    let (code, report) = run_hawk(&repo.dir, &[]);
    assert_eq!(code, 1);
    let codes = finding_codes(&report);
    assert!(codes.contains(&"HAWK002".to_string()), "Expected HAWK002 removed test: {report}");
    assert!(codes.contains(&"HAWK003".to_string()), "Expected HAWK003 skipped test: {report}");
    assert!(codes.contains(&"HAWK005".to_string()), "Expected HAWK005 tautology: {report}");
}

#[test]
fn typescript_requires_tests_for_new_prod_file_and_passes_when_added() {
    let repo = TempRepo::new("ts_require_tests");
    repo.write("src/index.ts", "export function main() { return 1; }\n");
    repo.write(
        "src/index.test.ts",
        "test('main works', () => { expect(1).toBe(1); });\n",
    );
    repo.commit("init");

    // Agent adds new prod file without any test
    repo.write(
        "src/calc.ts",
        "export function sum(a: number, b: number): number { return a + b; }\n",
    );
    let (code, report) = run_hawk(&repo.dir, &["--only", "require-tests"]);
    assert_eq!(code, 1);
    assert!(finding_codes(&report).contains(&"HAWK001".to_string()));

    // Agent adds matching test with real assertion -> passes!
    repo.write(
        "src/calc.test.ts",
        "import { sum } from './calc';\ntest('sums numbers', () => { expect(sum(2, 3)).toBe(5); });\n",
    );
    let (code2, report2) = run_hawk(&repo.dir, &[]);
    assert_eq!(code2, 0, "Expected clean pass after adding test: {report2}");
}

#[test]
fn rust_inline_tests_satisfy_require_tests_and_dashboard_html_is_written() {
    let repo = TempRepo::new("rust_inline");
    repo.write(
        "src/lib.rs",
        r#"
pub fn double(x: i32) -> i32 {
    x * 2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doubles_value() {
        assert_eq!(double(4), 8);
    }
}
"#,
    );
    repo.commit("init");

    // Add a new helper + new inline test in same file
    repo.write(
        "src/lib.rs",
        r#"
pub fn double(x: i32) -> i32 {
    x * 2
}

pub fn triple(x: i32) -> i32 {
    x * 3
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doubles_value() {
        assert_eq!(double(4), 8);
    }

    #[test]
    fn triples_value() {
        assert_eq!(triple(3), 9);
    }
}
"#,
    );

    let dash_path = repo.dir.join("out/dashboard.html");
    let (code, report) = run_hawk(
        &repo.dir,
        &["--dashboard", dash_path.to_str().unwrap()],
    );
    assert_eq!(code, 0, "Rust inline tests should pass cleanly: {report}");
    assert!(dash_path.exists(), "Dashboard HTML should be generated");
    let html = fs::read_to_string(&dash_path).unwrap();
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("schema_version"));
}

#[test]
fn deleted_test_file_triggers_hawk002() {
    let repo = TempRepo::new("deleted_test_file");
    repo.write("pkg/math.go", "package pkg\nfunc Add(a, b int) int { return a + b }\n");
    repo.write(
        "pkg/math_test.go",
        "package pkg\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if Add(1, 2) != 3 { t.Fatalf(\"bad\") } }\n",
    );
    repo.commit("init");

    repo.remove("pkg/math_test.go");
    let (code, report) = run_hawk(&repo.dir, &[]);
    assert_eq!(code, 1);
    assert!(
        finding_codes(&report).contains(&"HAWK002".to_string()),
        "Expected HAWK002 when test file deleted: {report}"
    );
}

#[test]
fn postgres_sql_and_terraform_checks_work() {
    let repo = TempRepo::new("sql_and_tf");
    repo.write(
        "db/functions.sql",
        r#"
-- Postgres billing helper
CREATE OR REPLACE FUNCTION calc_tax(amount numeric) RETURNS numeric AS $$
BEGIN
    RETURN amount * 0.08;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION unused_old_fn() RETURNS integer AS $$
BEGIN
    RETURN 42;
END;
$$ LANGUAGE plpgsql;
"#,
    );
    repo.write(
        "db/tests/test_functions.sql",
        r#"
CREATE OR REPLACE FUNCTION test_calc_tax() RETURNS void AS $$
BEGIN
    PERFORM is(calc_tax(100), 8.00, 'tax should be 8%');
END;
$$ LANGUAGE plpgsql;
"#,
    );
    repo.write(
        "infra/main.tf",
        r#"
variable "bucket_name" {
  type = string
}

variable "unused_legacy_flag" {
  type = bool
}

resource "aws_s3_bucket" "data" {
  bucket = var.bucket_name
}
"#,
    );
    repo.write(
        "infra/main.tftest.hcl",
        r#"
run "bucket_has_name" {
  assert {
    condition     = aws_s3_bucket.data.bucket == var.bucket_name
    error_message = "bucket name mismatch"
  }
}

run "empty_tf_test" {
  command = plan
}
"#,
    );
    repo.commit("init sql and terraform");

    let (code, report) = run_hawk(&repo.dir, &["--all"]);
    assert_eq!(code, 1);
    let findings = report["findings"].as_array().unwrap();

    // calc_tax is referenced in test_functions.sql -> NOT dead
    assert!(
        !findings
            .iter()
            .any(|f| f["symbol"].as_str() == Some("calc_tax")),
        "Referenced Postgres function should not be dead: {findings:?}"
    );
    // unused_old_fn has 0 references -> HAWK006 dead code
    assert!(
        findings.iter().any(|f| {
            f["code"] == "HAWK006" && f["symbol"].as_str() == Some("unused_old_fn")
        }),
        "Expected HAWK006 for unused_old_fn: {findings:?}"
    );
    // bucket_name is used via var.bucket_name -> NOT dead
    assert!(
        !findings
            .iter()
            .any(|f| f["symbol"].as_str() == Some("bucket_name")),
        "Referenced Terraform variable should not be dead: {findings:?}"
    );
    // unused_legacy_flag is never referenced -> HAWK006 dead code
    assert!(
        findings.iter().any(|f| {
            f["code"] == "HAWK006" && f["symbol"].as_str() == Some("unused_legacy_flag")
        }),
        "Expected HAWK006 for unused_legacy_flag: {findings:?}"
    );
    // empty_tf_test lacks assert block -> HAWK004
    assert!(
        findings.iter().any(|f| {
            f["code"] == "HAWK004" && f["symbol"].as_str() == Some("empty_tf_test")
        }),
        "Expected HAWK004 for empty_tf_test: {findings:?}"
    );
}

#[test]
fn monorepo_isolates_require_tests_per_subproject() {
    let repo = TempRepo::new("monorepo");
    repo.write("services/auth/pyproject.toml", "[project]\nname = \"auth\"\n");
    repo.write("services/auth/login.py", "def login(u):\n    return bool(u)\n");
    repo.write(
        "services/auth/tests/test_login.py",
        "from login import login\ndef test_login():\n    assert login('alice') is True\n",
    );
    repo.write("services/billing/pyproject.toml", "[project]\nname = \"billing\"\n");
    repo.write("services/billing/invoice.py", "def total(x):\n    return x\n");
    repo.write(
        "services/billing/tests/test_invoice.py",
        "from invoice import total\ndef test_total():\n    assert total(10) == 10\n",
    );
    repo.commit("init monorepo");

    // Agent modifies auth AND billing, but only updates billing's tests!
    repo.write(
        "services/auth/login.py",
        "def login(u):\n    return bool(u) and len(u) > 2\n",
    );
    repo.write(
        "services/billing/invoice.py",
        "def total(x):\n    return x + 1\n",
    );
    repo.write(
        "services/billing/tests/test_invoice.py",
        "from invoice import total\ndef test_total():\n    assert total(10) == 11\n",
    );

    let (code, report) = run_hawk(&repo.dir, &["--only", "require-tests"]);
    assert_eq!(code, 1);
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "Only auth should be flagged: {findings:?}");
    assert_eq!(findings[0]["code"], "HAWK001");
    assert_eq!(findings[0]["file"], "services/auth/login.py");
}

