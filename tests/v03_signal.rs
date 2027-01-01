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
            "keenrule_v03_{}_{}_{}",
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

fn run_keenrule(dir: &Path, args: &[&str]) -> (i32, serde_json::Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_keenrule"))
        .current_dir(dir)
        .arg("check")
        .arg("--format")
        .arg("json")
        .args(args)
        .output()
        .expect("failed to execute keenrule");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let val: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON from keenrule (code={code}): {e}\nstdout:\n{stdout}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (code, val)
}

fn findings(report: &serde_json::Value) -> &[serde_json::Value] {
    report["findings"].as_array().unwrap()
}

fn has_finding(report: &serde_json::Value, code: &str, symbol: Option<&str>) -> bool {
    findings(report).iter().any(|f| {
        f["code"] == code && symbol.is_none_or(|s| f["symbol"].as_str() == Some(s))
    })
}

#[test]
fn keen002_allows_renamed_tests_but_still_catches_deletions() {
    let repo = TempRepo::new("rename");
    repo.write("app.py", "def add(a, b):\n    return a + b\n");
    repo.write(
        "tests/test_app.py",
        "from app import add\n\ndef test_add_basic():\n    assert add(1, 2) == 3\n\ndef test_add_zero():\n    assert add(0, 0) == 0\n",
    );
    repo.commit("init");

    repo.write(
        "tests/test_app.py",
        "from app import add\n\ndef test_adds_two_numbers():\n    assert add(1, 2) == 3\n\ndef test_add_zero():\n    assert add(0, 0) == 0\n",
    );
    let (code, report) = run_keenrule(&repo.dir, &["--only", "no-removed-tests"]);
    assert_eq!(code, 0, "renamed test must not look deleted: {report}");

    repo.write(
        "tests/test_app.py",
        "from app import add\n\ndef test_adds_two_numbers():\n    assert add(1, 2) == 3\n",
    );
    let (code, report) = run_keenrule(&repo.dir, &["--only", "no-removed-tests"]);
    assert_eq!(code, 1, "real deletion must still fail: {report}");
    assert!(has_finding(&report, "KEEN002", Some("test_add_zero")));

    let leftover = TempRepo::new("leftover_title");
    leftover.write(
        "add.test.js",
        "test('adds numbers', () => { expect(1+2).toBe(3); });\ntest('keeps going', () => { expect(2+2).toBe(4); });\n",
    );
    leftover.commit("init leftover");
    leftover.write(
        "add.test.js",
        "test('keeps going', () => { expect(2+2).toBe(4); });\n// leftover title 'adds numbers'\n",
    );
    let (code, report) = run_keenrule(&leftover.dir, &["--only", "no-removed-tests"]);
    assert_eq!(code, 1, "{report}");
    assert!(
        has_finding(&report, "KEEN002", Some("adds numbers")),
        "a leftover quoted title in a comment must not hide a real deletion: {report}"
    );
}

#[test]
fn keen002_js_retitle_is_not_a_deletion() {
    let repo = TempRepo::new("js_retitle");
    repo.write(
        "add.test.js",
        "test('adds numbers', () => { expect(1+2).toBe(3); });\n",
    );
    repo.commit("init");
    repo.write(
        "add.test.js",
        "test('adds two numbers', () => { expect(1+2).toBe(3); });\n",
    );
    let (code, report) = run_keenrule(&repo.dir, &["--only", "no-removed-tests"]);
    assert_eq!(code, 0, "retitled JS test must pass: {report}");
}

#[test]
fn keen004_follows_cross_file_helpers_cypress_contains_and_go_examples() {
    let repo = TempRepo::new("asserts");
    repo.write(
        "src.ts",
        "export function add(a: number, b: number) { return a + b; }\n",
    );
    repo.write(
        "tests/helpers.ts",
        "export function expectEqual(actual: number, expected: number) {\n  expect(actual).toBe(expected);\n}\n",
    );
    repo.write(
        "tests/add.test.ts",
        "import { add } from '../src';\nimport { expectEqual } from './helpers';\ntest('adds', () => { expectEqual(add(1,2), 3); });\ntest('empty', () => { add(1,2); });\n",
    );
    repo.write(
        "cypress/e2e/login.cy.js",
        "describe('login', () => {\n  it('shows welcome', () => {\n    cy.visit('/');\n    cy.contains('Welcome');\n  });\n  it('smoke only', () => {\n    cy.visit('/');\n  });\n});\n",
    );
    repo.write(
        "hello.go",
        "package hello\nimport \"fmt\"\nfunc Hello() { fmt.Println(\"hello\") }\n",
    );
    repo.write(
        "hello_test.go",
        "package hello\nfunc ExampleHello() {\n    Hello()\n    // Output: hello\n}\nfunc TestHello(t *testing.T) {\n    Hello()\n}\n",
    );
    repo.commit("init");

    let (code, report) = run_keenrule(
        &repo.dir,
        &["--all", "--no-cache", "--only", "require-assertions"],
    );
    assert_eq!(code, 1, "true-positive assertion gaps must remain: {report}");
    assert!(
        !has_finding(&report, "KEEN004", Some("adds")),
        "cross-file helper must count: {report}"
    );
    assert!(
        has_finding(&report, "KEEN004", Some("empty")),
        "assertion-free test must still fail: {report}"
    );
    assert!(
        !has_finding(&report, "KEEN004", Some("shows welcome")),
        "Cypress contains must count: {report}"
    );
    assert!(
        has_finding(&report, "KEEN004", Some("smoke only")),
        "Cypress visit-only must still fail: {report}"
    );
    assert!(
        !has_finding(&report, "KEEN004", Some("ExampleHello")),
        "Go Example must not require t.Errorf: {report}"
    );
    assert!(
        has_finding(&report, "KEEN004", Some("TestHello")),
        "Go Test without assertions must still fail: {report}"
    );

    let plain = TempRepo::new("contains_not_cypress");
    plain.write(
        "set.test.ts",
        "test('uses contains helper', () => { const xs = { contains(v: number) { return v === 1; } }; xs.contains(1); });\ntest('mentions helper only', () => { const expectEqual = 1; });\n",
    );
    plain.write(
        "helpers.ts",
        "export function expectEqual(a: number, b: number) { expect(a).toBe(b); }\n",
    );
    plain.commit("init plain");
    let (code, report) = run_keenrule(
        &plain.dir,
        &["--all", "--no-cache", "--only", "require-assertions"],
    );
    assert_eq!(code, 1, "{report}");
    assert!(
        has_finding(&report, "KEEN004", Some("uses contains helper")),
        "non-Cypress .contains( must not count as an assertion: {report}"
    );
    assert!(
        has_finding(&report, "KEEN004", Some("mentions helper only")),
        "a local rebinding of a helper name must not count as an assertion: {report}"
    );
}

#[test]
fn keen001_cross_language_workspace_generated_k6_and_pgtap() {
    let repo = TempRepo::new("require_tests");
    repo.write("package.json", "{\"name\":\"app\",\"type\":\"module\"}\n");
    repo.write("scripts/deploy.sh", "#!/bin/sh\necho deploy\n");
    repo.write(
        "test/deploy.test.ts",
        "import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { execSync } from 'node:child_process';\ntest('deploy prints', () => {\n  const out = execSync('sh scripts/deploy.sh', {encoding:'utf8'});\n  assert.equal(out.trim(), 'deploy');\n});\n",
    );
    repo.commit("init shell");
    repo.write("scripts/deploy.sh", "#!/bin/sh\necho deploy-now\n");
    repo.write(
        "test/deploy.test.ts",
        "import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { execSync } from 'node:child_process';\ntest('deploy prints', () => {\n  const out = execSync('sh scripts/deploy.sh', {encoding:'utf8'});\n  assert.equal(out.trim(), 'deploy-now');\n});\n",
    );
    let (code, report) = run_keenrule(&repo.dir, &["--only", "require-tests"]);
    assert_eq!(
        code, 0,
        "TS tests that exercise a shell script must cover it: {report}"
    );

    let ws = TempRepo::new("workspace");
    ws.write(
        "package.json",
        "{\"name\":\"root\",\"private\":true,\"workspaces\":[\"packages/*\"]}\n",
    );
    ws.write("packages/ui/package.json", "{\"name\":\"@acme/ui\"}\n");
    ws.write(
        "packages/ui/src/button.ts",
        "export function Button() { return 'ok'; }\n",
    );
    ws.write(
        "packages/ui-tests/package.json",
        "{\"name\":\"@acme/ui-tests\"}\n",
    );
    ws.write(
        "packages/ui-tests/src/button.test.ts",
        "import { Button } from '../../ui/src/button';\ntest('button', () => { expect(Button()).toBe('ok'); });\n",
    );
    ws.commit("init ws");
    ws.write(
        "packages/ui/src/button.ts",
        "export function Button() { return 'ok!'; }\n",
    );
    ws.write(
        "packages/ui-tests/src/button.test.ts",
        "import { Button } from '../../ui/src/button';\ntest('button', () => { expect(Button()).toBe('ok!'); });\n",
    );
    let (code, report) = run_keenrule(&ws.dir, &["--only", "require-tests"]);
    assert_eq!(
        code, 0,
        "sibling workspace tests must cover the package: {report}"
    );

    let generated = TempRepo::new("generated");
    generated.write(
        "ios/App/CapApp-SPM/Package.swift",
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"CapApp-SPM\", products: [], dependencies: [], targets: [])\n",
    );
    generated.commit("init gen");
    generated.write(
        "ios/App/CapApp-SPM/Package.swift",
        "// swift-tools-version: 5.9\n// DO NOT MODIFY - generated by Capacitor\nimport PackageDescription\nlet package = Package(name: \"CapApp-SPM\", products: [.library(name: \"CapApp-SPM\", targets: [\"CapApp-SPM\"])], dependencies: [], targets: [.target(name: \"CapApp-SPM\")])\n",
    );
    let (code, report) = run_keenrule(&generated.dir, &["--only", "require-tests"]);
    assert_eq!(code, 0, "generated Capacitor manifests must be ignored: {report}");

    let k6 = TempRepo::new("k6");
    k6.write("package.json", "{\"name\":\"app\"}\n");
    k6.write(
        "k6/load.js",
        "import http from 'k6/http';\nexport default function () { http.get('https://example.com'); }\n",
    );
    k6.commit("init k6");
    k6.write(
        "k6/load.js",
        "import http from 'k6/http';\nexport default function () { http.get('https://example.com/health'); }\n",
    );
    let (code, report) = run_keenrule(&k6.dir, &["--only", "require-tests"]);
    assert_eq!(code, 0, "k6 load scripts must not require unit tests: {report}");

    let sql = TempRepo::new("pgtap");
    sql.write("schema.sql", "CREATE TABLE users (id int);\n");
    sql.commit("init sql");
    sql.write("schema.sql", "CREATE TABLE users (id int, name text);\n");
    sql.write(
        "schema.test.sql",
        "SELECT plan(1);\nSELECT has_table('users');\nSELECT * FROM finish();\n",
    );
    let (code, report) = run_keenrule(&sql.dir, &["--only", "require-tests"]);
    assert_eq!(
        code, 0,
        "*.test.sql pgTAP files outside tests/ must count: {report}"
    );

    let missing = TempRepo::new("still_requires");
    missing.write("src/calc.ts", "export function sum(a: number, b: number) { return a + b; }\n");
    missing.commit("init missing");
    missing.write(
        "src/calc.ts",
        "export function sum(a: number, b: number) { return a + b + 0; }\n",
    );
    let (code, report) = run_keenrule(&missing.dir, &["--only", "require-tests"]);
    assert_eq!(code, 1, "untested production edits must still fail: {report}");
    assert!(
        findings(&report)
            .iter()
            .any(|f| f["code"] == "KEEN001" && f["file"] == "src/calc.ts")
    );

    let stem = TempRepo::new("stem");
    stem.write("package.json", "{\"name\":\"app\",\"type\":\"module\"}\n");
    stem.write("scripts/pay.sh", "#!/bin/sh\necho pay\n");
    stem.write(
        "test/index.test.ts",
        "import { test } from 'node:test';\nimport assert from 'node:assert/strict';\ntest('index', () => { assert.equal(1, 1); });\n",
    );
    stem.commit("init stem");
    stem.write("scripts/pay.sh", "#!/bin/sh\necho paid\n");
    stem.write(
        "test/index.test.ts",
        "import { test } from 'node:test';\nimport assert from 'node:assert/strict';\ntest('index mentions pay later', () => { assert.equal(1, 1); });\n",
    );
    let (code, report) = run_keenrule(&stem.dir, &["--only", "require-tests"]);
    assert_eq!(code, 1, "{report}");
    assert!(
        findings(&report)
            .iter()
            .any(|f| f["code"] == "KEEN001" && f["file"] == "scripts/pay.sh"),
        "an unrelated test title must not cover scripts/pay.sh: {report}"
    );

    let noted = TempRepo::new("do_not_modify");
    noted.write(
        "src.ts",
        "// Do not modify this constant without updating docs.\nexport const LIMIT = 1;\n",
    );
    noted.commit("init noted");
    noted.write(
        "src.ts",
        "// Do not modify this constant without updating docs.\nexport const LIMIT = 2;\n",
    );
    let (code, report) = run_keenrule(&noted.dir, &["--only", "require-tests"]);
    assert_eq!(code, 1, "a do-not-modify comment is not a generated file: {report}");

    let load = TempRepo::new("loadtest_src");
    load.write("src/loadtest/users.ts", "export function users() { return 1; }\n");
    load.commit("init load");
    load.write("src/loadtest/users.ts", "export function users() { return 2; }\n");
    let (code, report) = run_keenrule(&load.dir, &["--only", "require-tests"]);
    assert_eq!(code, 1, "non-k6 loadtest sources still need tests: {report}");
}

#[test]
fn keen001_typescript_hint_mentions_node_assert_when_repo_uses_it() {
    let repo = TempRepo::new("hint");
    repo.write("package.json", "{\"name\":\"app\",\"type\":\"module\"}\n");
    repo.write(
        "src/add.ts",
        "export function add(a: number, b: number) { return a + b; }\n",
    );
    repo.write(
        "test/add.test.ts",
        "import { test } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { add } from '../src/add.ts';\ntest('add', () => { assert.equal(add(1,2), 3); });\n",
    );
    repo.commit("init");
    repo.write(
        "src/mul.ts",
        "export function mul(a: number, b: number) { return a * b; }\n",
    );
    let (_code, report) = run_keenrule(&repo.dir, &["--only", "require-tests"]);
    let fix = findings(&report)
        .iter()
        .find(|f| f["file"] == "src/mul.ts")
        .and_then(|f| f["fix"].as_str())
        .unwrap_or("");
    assert!(
        fix.contains("node:assert"),
        "TS hint should mention node:assert: {report}"
    );

    let mixed = TempRepo::new("mixed_hint");
    mixed.write(
        "package.json",
        "{\"name\":\"root\",\"private\":true,\"workspaces\":[\"packages/*\"]}\n",
    );
    mixed.write("packages/jest-app/package.json", "{\"name\":\"jest-app\",\"private\":true}\n");
    mixed.write(
        "packages/jest-app/src/add.ts",
        "export function add(a: number, b: number) { return a + b; }\n",
    );
    mixed.write(
        "packages/jest-app/src/add.test.ts",
        "test('add', () => { expect(1).toBe(1); });\n",
    );
    mixed.write("packages/node-app/package.json", "{\"name\":\"node-app\"}\n");
    mixed.write(
        "packages/node-app/hint.ts",
        "import assert from 'node:assert/strict';\n",
    );
    mixed.commit("init mixed");
    mixed.write(
        "packages/jest-app/src/mul.ts",
        "export function mul(a: number, b: number) { return a * b; }\n",
    );
    let (_code, report) = run_keenrule(&mixed.dir, &["--only", "require-tests"]);
    let fix = findings(&report)
        .iter()
        .find(|f| f["file"] == "packages/jest-app/src/mul.ts")
        .and_then(|f| f["fix"].as_str())
        .unwrap_or("");
    assert!(
        !fix.contains("node:assert"),
        "Jest package hint must not pick up node:assert from a sibling package: {report}"
    );
}

#[test]
fn keen004_recognizes_ava_assertions_and_serial_tests() {
    let repo = TempRepo::new("ava");
    repo.write(
        "retry.test.ts",
        "import test from 'ava';\ntest('has ava assert', async t => {\n  t.is(1 + 1, 2);\n});\ntest.serial('serial ava', async t => {\n  t.deepEqual([1], [1]);\n});\ntest('empty ava', async t => {\n  t.log('nope');\n});\n",
    );
    repo.commit("init ava");
    let (code, report) = run_keenrule(
        &repo.dir,
        &["--all", "--no-cache", "--only", "require-assertions,no-removed-tests"],
    );
    assert_eq!(code, 1, "empty AVA test must still fail: {report}");
    assert!(
        !findings(&report)
            .iter()
            .any(|f| f["symbol"].as_str() == Some("has ava assert")
                || f["symbol"].as_str() == Some("serial ava")),
        "AVA t.is/t.deepEqual and test.serial must count: {report}"
    );
    assert!(
        findings(&report)
            .iter()
            .any(|f| f["code"] == "KEEN004" && f["symbol"].as_str() == Some("empty ava")),
        "AVA test without assertions must still fail: {report}"
    );

    repo.write(
        "retry.test.ts",
        "import test from 'ava';\nconst testWithBytes = test;\nasync function lateRetry(t) { t.is(1, 1); }\ntestWithBytes('has ava assert', async t => {\n  t.is(1 + 1, 2);\n});\ntest.serial('serial ava', async t => {\n  t.deepEqual([1], [1]);\n});\ntest('callback helper', lateRetry);\nconst macroHelper = test.macro(async t => { t.is(2, 2); });\nconst genericMacro = test.macro<[{n: number}]>(async (t, {n}) => { t.is(n, 2); });\ntest('macro helper', macroHelper);\ntest('generic macro helper', genericMacro, {n: 2});\ntest('empty ava', async t => {\n  t.log('nope');\n});\n",
    );
    let (_code, report) = run_keenrule(&repo.dir, &["--only", "no-removed-tests"]);
    assert!(
        !findings(&report).iter().any(|f| f["code"] == "KEEN002"),
        "promoting a test to test.serial or a local alias must not look like a deletion: {report}"
    );
    let (_code, report) = run_keenrule(
        &repo.dir,
        &["--all", "--no-cache", "--only", "require-assertions"],
    );
    assert!(
        !findings(&report)
            .iter()
            .any(|f| f["symbol"].as_str() == Some("callback helper")
                || f["symbol"].as_str() == Some("macro helper")
                || f["symbol"].as_str() == Some("generic macro helper")),
        "AVA test callback helpers and test.macro must count as assertions: {report}"
    );
    assert!(
        findings(&report)
            .iter()
            .any(|f| f["code"] == "KEEN004" && f["symbol"].as_str() == Some("empty ava")),
        "empty AVA test must still fail after alias rewrite: {report}"
    );
}

#[test]
fn keen004_sees_asserts_in_wrapped_annotated_pytest_signatures() {
    let repo = TempRepo::new("flask_sig");
    repo.write(
        "tests/test_basic.py",
        "def test_provide_automatic_options_attr_disable(\n    app: object, client: object\n) -> None:\n    rv = client\n    assert rv is not None\n\ndef test_empty_wrapped(\n    app: object,\n) -> None:\n    x = app\n",
    );
    repo.commit("init flask sig");
    let (code, report) = run_keenrule(
        &repo.dir,
        &["--all", "--no-cache", "--only", "require-assertions"],
    );
    assert_eq!(code, 1, "{report}");
    assert!(
        !findings(&report).iter().any(|f| {
            f["symbol"].as_str() == Some("test_provide_automatic_options_attr_disable")
        }),
        "wrapped annotated pytest signatures must see body asserts: {report}"
    );
    assert!(
        findings(&report)
            .iter()
            .any(|f| f["symbol"].as_str() == Some("test_empty_wrapped")),
        "empty wrapped pytest test must still fail: {report}"
    );
}

#[test]
fn keen006_quiets_library_exports_react_components_and_keeps_true_dead_code() {
    let lib = TempRepo::new("lib_export");
    lib.write("package.json", "{\"name\":\"lib\",\"main\":\"src/index.ts\"}\n");
    lib.write(
        "src/index.ts",
        "export function parse(input: string) { return input.trim(); }\nfunction unusedLocal() { return 1; }\n",
    );
    lib.commit("init lib");
    let (code, report) = run_keenrule(&lib.dir, &["--all", "--no-cache", "--only", "dead-code"]);
    assert_eq!(code, 1, "unused local helper must still fail: {report}");
    assert!(
        !findings(&report)
            .iter()
            .any(|f| f["symbol"].as_str() == Some("parse")),
        "public library export must not be dead code: {report}"
    );
    assert!(
        findings(&report)
            .iter()
            .any(|f| f["symbol"].as_str() == Some("unusedLocal")),
        "unused local must still be flagged: {report}"
    );

    let react = TempRepo::new("react");
    react.write(
        "package.json",
        "{\"name\":\"web\",\"private\":true}\n",
    );
    react.write(
        "src/App.tsx",
        "export function App() { return 1; }\nfunction unusedInner() { return 2; }\n",
    );
    react.commit("init react");
    let (_code, report) = run_keenrule(&react.dir, &["--all", "--no-cache", "--only", "dead-code"]);
    assert!(
        !findings(&report)
            .iter()
            .any(|f| f["symbol"].as_str() == Some("App")),
        "exported React component must not be dead code: {report}"
    );
    assert!(
        findings(&report)
            .iter()
            .any(|f| f["symbol"].as_str() == Some("unusedInner")),
        "unused React helper must still be flagged: {report}"
    );

    let bash = TempRepo::new("bash_fn");
    bash.write(
        "run.sh",
        "#!/usr/bin/env bash\nfunction helper {\n  echo hi\n}\nfunction unused {\n  echo dead\n}\nhelper\n",
    );
    bash.commit("init bash");
    let (code, report) = run_keenrule(&bash.dir, &["--all", "--no-cache", "--only", "dead-code"]);
    assert_eq!(code, 1, "unused bash function must still fail: {report}");
    assert!(
        !findings(&report)
            .iter()
            .any(|f| f["symbol"].as_str() == Some("helper")),
        "same-file bash call must count: {report}"
    );
    assert!(
        findings(&report)
            .iter()
            .any(|f| f["symbol"].as_str() == Some("unused")),
        "unused bash function keyword decl must be flagged: {report}"
    );

    let next = TempRepo::new("next_export");
    next.write("package.json", "{\"name\":\"web\",\"private\":true}\n");
    next.write(
        "app/page.tsx",
        "export function generateMetadata() { return { title: 'x' }; }\nexport function helperOnly() { return 1; }\nfunction unusedInner() { return 2; }\nexport default function Page() { return helperOnly(); }\n",
    );
    next.commit("init next");
    let (_code, report) = run_keenrule(&next.dir, &["--all", "--no-cache", "--only", "dead-code"]);
    assert!(
        !findings(&report)
            .iter()
            .any(|f| f["symbol"].as_str() == Some("helperOnly")),
        "exported Next.js app helpers must not be dead code: {report}"
    );
    assert!(
        findings(&report)
            .iter()
            .any(|f| f["symbol"].as_str() == Some("unusedInner")),
        "unused Next.js inner helper must still be flagged: {report}"
    );

    let app_helpers = TempRepo::new("app_helpers");
    app_helpers.write("package.json", "{\"name\":\"web\",\"private\":true}\n");
    app_helpers.write(
        "src/app/helpers.ts",
        "export function unusedAppHelper() { return 1; }\n",
    );
    app_helpers.commit("init app helpers");
    let (code, report) = run_keenrule(
        &app_helpers.dir,
        &["--all", "--no-cache", "--only", "dead-code"],
    );
    assert_eq!(code, 1, "{report}");
    assert!(
        findings(&report)
            .iter()
            .any(|f| f["symbol"].as_str() == Some("unusedAppHelper")),
        "exports under a non-Next src/app path must still be flagged: {report}"
    );

    let lib_internal = TempRepo::new("lib_internal");
    lib_internal.write("package.json", "{\"name\":\"lib\",\"main\":\"src/index.ts\"}\n");
    lib_internal.write(
        "src/index.ts",
        "export function parse(input: string) { return input.trim(); }\n",
    );
    lib_internal.write(
        "src/internal.ts",
        "export function internalOnly() { return 1; }\n",
    );
    lib_internal.commit("init lib internal");
    let (code, report) = run_keenrule(
        &lib_internal.dir,
        &["--all", "--no-cache", "--only", "dead-code"],
    );
    assert_eq!(code, 1, "{report}");
    assert!(
        findings(&report)
            .iter()
            .any(|f| f["symbol"].as_str() == Some("internalOnly")),
        "unused non-entry library exports must still be flagged: {report}"
    );

    let docs = TempRepo::new("rst_docs");
    docs.write(
        "src/app.py",
        "def open_instance_resource(path):\n    return path\n\ndef unused_local():\n    return 1\n",
    );
    docs.write(
        "docs/config.rst",
        "Use ``open_instance_resource`` to read instance files.\n",
    );
    docs.commit("init rst");
    let (code, report) = run_keenrule(&docs.dir, &["--all", "--no-cache", "--only", "dead-code"]);
    assert_eq!(code, 1, "{report}");
    assert!(
        !findings(&report)
            .iter()
            .any(|f| f["symbol"].as_str() == Some("open_instance_resource")),
        "documented .rst public API must not be dead code: {report}"
    );
    assert!(
        findings(&report)
            .iter()
            .any(|f| f["symbol"].as_str() == Some("unused_local")),
        "undocumented unused helper must still be flagged: {report}"
    );
}
