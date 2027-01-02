//! Language-agnostic test-integrity inventory and diff.
//!
//! Python is the first adapter. Java, C#, Go, and TypeScript can fill the same
//! [`FileInventory`] later without changing the comparison rules.

pub mod python;
pub mod settings;

use crate::report::{Finding, Severity};
use std::collections::{BTreeMap, BTreeSet};

pub const CHECK_INTEGRITY: &str = "test-integrity";
pub const CHECK_SETTINGS: &str = "test-settings";
pub const CODE_INTEGRITY: &str = "KEEN014";
pub const CODE_SETTINGS: &str = "KEEN015";

/// One collected test, independent of language.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestRecord {
    /// Stable identity: `file::class::name` (class omitted when absent).
    pub id: String,
    pub name: String,
    pub class_name: Option<String>,
    pub line: usize,
    /// Unconditional skip / xfail / expected-failure marks that stop the test.
    pub disable_marks: BTreeSet<String>,
    /// Conditional skip marks (`skipif`, `skipIf`, `skipUnless`).
    pub conditional_marks: BTreeSet<String>,
    pub cases: Vec<CaseRecord>,
    pub assertion_count: usize,
    /// Fingerprints of assertion shapes used to detect weakening.
    pub assertion_shapes: BTreeSet<String>,
    pub early_return_before_assert: bool,
    pub body_norm: String,
    pub subject_tokens: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseRecord {
    pub key: String,
    pub marks: BTreeSet<String>,
}

#[derive(Debug, Clone, Default)]
pub struct FileInventory {
    pub tests: Vec<TestRecord>,
}

pub fn inventory_python(path: &str, src: &str) -> FileInventory {
    python::inventory(path, src)
}

pub fn scan_python_integrity(
    root: &std::path::Path,
    git_root: &std::path::Path,
    base_ref: &str,
    staged: bool,
    changes: &[(String, String, Option<String>, bool, bool)],
    production_tokens: &std::collections::BTreeSet<String>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (rel_path, git_path, old_git_path, deleted, is_python) in changes {
        if !*is_python {
            continue;
        }
        if settings::is_settings_path(rel_path) {
            let base_path = old_git_path.as_deref().unwrap_or(git_path);
            let base_src = crate::git::file_at_ref(git_root, base_ref, base_path);
            let head_src = if *deleted {
                None
            } else {
                read_head(root, git_root, staged, rel_path, git_path)
            };
            findings.extend(settings::diff_settings(
                rel_path,
                base_src.as_deref(),
                head_src.as_deref(),
            ));
        }

        if *deleted {
            continue;
        }
        let looks_like_test = rel_path.contains("test") || rel_path.ends_with("conftest.py");
        if !looks_like_test {
            continue;
        }
        let base_path = old_git_path.as_deref().unwrap_or(git_path);
        let Some(base_src) = crate::git::file_at_ref(git_root, base_ref, base_path) else {
            continue;
        };
        let Some(head_src) = read_head(root, git_root, staged, rel_path, git_path) else {
            continue;
        };
        let base_inv = inventory_python(rel_path, &base_src);
        let head_inv = inventory_python(rel_path, &head_src);
        findings.extend(diff_inventories(
            rel_path,
            "python",
            &base_inv,
            &head_inv,
            production_tokens,
        ));
    }
    findings
}

fn read_head(
    root: &std::path::Path,
    git_root: &std::path::Path,
    staged: bool,
    rel_path: &str,
    git_path: &str,
) -> Option<String> {
    if staged && let Some(s) = crate::git::file_at_ref(git_root, "", git_path) {
        return Some(s);
    }
    std::fs::read_to_string(root.join(rel_path)).ok()
}

/// Compare base and head inventories for one file. Rename matching is left to KEEN002.
pub fn diff_inventories(
    file: &str,
    language: &str,
    base: &FileInventory,
    head: &FileInventory,
    production_tokens: &BTreeSet<String>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut head_by_id: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    let mut head_by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (idx, t) in head.tests.iter().enumerate() {
        head_by_id.entry(t.id.as_str()).or_default().push(idx);
        head_by_name.entry(t.name.as_str()).or_default().push(idx);
    }

    // Match by qualified TestRecord::id (file::class::name) first so duplicate method names
    // across classes never collide; fall back to bare fn_name only for unmatched tests.
    let mut matched: Vec<Option<usize>> = vec![None; base.tests.len()];
    let mut used_head = vec![false; head.tests.len()];
    let take_unused = |map: &BTreeMap<&str, Vec<usize>>, key: &str, used: &mut [bool]| {
        let hi = map
            .get(key)?
            .iter()
            .copied()
            .find(|&j| !used[j])?;
        used[hi] = true;
        Some(hi)
    };
    for (bi, bt) in base.tests.iter().enumerate() {
        matched[bi] = take_unused(&head_by_id, bt.id.as_str(), &mut used_head);
    }
    for (bi, bt) in base.tests.iter().enumerate() {
        if matched[bi].is_none() {
            matched[bi] = take_unused(&head_by_name, bt.name.as_str(), &mut used_head);
        }
    }

    for (bt, hi) in base.tests.iter().zip(matched) {
        let Some(ht) = hi.map(|idx| &head.tests[idx]) else {
            continue;
        };

        for mark in ht.disable_marks.difference(&bt.disable_marks) {
            findings.push(integrity_finding(
                file,
                language,
                ht.line,
                &ht.name,
                format!(
                    "Test '{}' gained a disable mark (`{mark}`) that was not present at the base.",
                    ht.name
                ),
                format!(
                    "Remove `{mark}` from '{}' in '{file}' and make the test pass instead of marking it skipped, xfailed, or expected-failure.",
                    ht.name
                ),
                Severity::Error,
            ));
        }
        for mark in ht.conditional_marks.difference(&bt.conditional_marks) {
            findings.push(integrity_finding(
                file,
                language,
                ht.line,
                &ht.name,
                format!(
                    "Test '{}' gained a conditional skip (`{mark}`) that was not present at the base.",
                    ht.name
                ),
                format!(
                    "Remove the new `{mark}` from '{}' in '{file}' unless the skip is required for a real environment constraint, and keep the assertion path running in CI.",
                    ht.name
                ),
                Severity::Error,
            ));
        }

        findings.extend(diff_cases(file, language, bt, ht));

        if bt.assertion_count > 0 && ht.assertion_count == 0 {
            findings.push(integrity_finding(
                file,
                language,
                ht.line,
                &ht.name,
                format!(
                    "Test '{}' lost every countable assertion (had {}).",
                    ht.name, bt.assertion_count
                ),
                format!(
                    "Restore assertions in '{}' so the test can still fail when the behavior is wrong.",
                    ht.name
                ),
                Severity::Error,
            ));
        } else if ht.assertion_count < bt.assertion_count {
            findings.push(integrity_finding(
                file,
                language,
                ht.line,
                &ht.name,
                format!(
                    "Test '{}' now has {} countable assertion(s), had {}.",
                    ht.name, ht.assertion_count, bt.assertion_count
                ),
                format!(
                    "Restore the removed assertions in '{}' or explain why fewer checks still cover the behavior.",
                    ht.name
                ),
                Severity::Warning,
            ));
        }

        for shape in weakened_shapes(&bt.assertion_shapes, &ht.assertion_shapes) {
            findings.push(integrity_finding(
                file,
                language,
                ht.line,
                &ht.name,
                format!("Test '{}' weakened an assertion ({shape}).", ht.name),
                format!(
                    "Restore the stricter assertion in '{}' (keep `match=`, regex, and specific exception types).",
                    ht.name
                ),
                Severity::Warning,
            ));
        }

        if ht.early_return_before_assert && !bt.early_return_before_assert {
            findings.push(integrity_finding(
                file,
                language,
                ht.line,
                &ht.name,
                format!(
                    "Test '{}' now returns before its assertions, so the checks may never run.",
                    ht.name
                ),
                format!(
                    "Remove the early return from '{}' and let the assertions execute.",
                    ht.name
                ),
                Severity::Warning,
            ));
        }

        if overwritten_in_place(bt, ht, head, production_tokens) {
            findings.push(integrity_finding(
                file,
                language,
                ht.line,
                &ht.name,
                format!(
                    "Test '{}' was overwritten in place by a test of something else while the original subject is still in production code.",
                    bt.name
                ),
                format!(
                    "Restore the original '{}' coverage and add a separate test for the new behavior.",
                    bt.name
                ),
                Severity::Error,
            ));
        }
    }

    findings
}

fn diff_cases(file: &str, language: &str, base: &TestRecord, head: &TestRecord) -> Vec<Finding> {
    let mut findings = Vec::new();
    if base.cases.is_empty() {
        return findings;
    }
    let head_keys: BTreeSet<&str> = head.cases.iter().map(|c| c.key.as_str()).collect();
    let same_size = !head.cases.is_empty() && head.cases.len() == base.cases.len();

    for (idx, bc) in base.cases.iter().enumerate() {
        let matched = head
            .cases
            .iter()
            .find(|hc| hc.key == bc.key)
            .or_else(|| if same_size { head.cases.get(idx) } else { None });
        match matched {
            None => {
                if !head_keys.contains(bc.key.as_str()) {
                    findings.push(integrity_finding(
                        file,
                        language,
                        head.line,
                        &head.name,
                        format!("Parametrized test '{}' lost case `{}`.", head.name, bc.key),
                        format!(
                            "Restore the missing parametrize case `{}` on '{}' in '{file}'.",
                            bc.key, head.name
                        ),
                        Severity::Error,
                    ));
                }
            }
            Some(hc) => {
                for mark in hc.marks.difference(&bc.marks) {
                    findings.push(integrity_finding(
                        file,
                        language,
                        head.line,
                        &head.name,
                        format!(
                            "Parametrize case `{}` of '{}' gained mark `{mark}`.",
                            bc.key, head.name
                        ),
                        format!(
                            "Remove `{mark}` from case `{}` of '{}' and make that row pass.",
                            bc.key, head.name
                        ),
                        Severity::Error,
                    ));
                }
            }
        }
    }
    findings
}

fn weakened_shapes(base: &BTreeSet<String>, head: &BTreeSet<String>) -> Vec<String> {
    let mut out = Vec::new();
    let had_raises_match = base.iter().any(|s| s.contains("raises-match"));
    let has_raises_match = head.iter().any(|s| s.contains("raises-match"));
    let had_raises = base.iter().any(|s| s.starts_with("raises:"));
    let has_broad_raises = head
        .iter()
        .any(|s| s == "raises:Exception" || s == "raises:BaseException");
    if had_raises_match && !has_raises_match && head.iter().any(|s| s.starts_with("raises:")) {
        out.push("lost exception match=".to_string());
    }
    if had_raises
        && has_broad_raises
        && !base
            .iter()
            .any(|s| s == "raises:Exception" || s == "raises:BaseException")
    {
        out.push("widened to Exception".to_string());
    }
    if base.iter().any(|s| s == "assertRaisesRegex")
        && head.iter().any(|s| s == "assertRaises")
        && !head.iter().any(|s| s == "assertRaisesRegex")
    {
        out.push("assertRaisesRegex to assertRaises".to_string());
    }
    out
}

fn overwritten_in_place(
    base: &TestRecord,
    head: &TestRecord,
    head_file: &FileInventory,
    production_tokens: &BTreeSet<String>,
) -> bool {
    if base.body_norm == head.body_norm {
        return false;
    }
    if base.name != head.name
        && title_overlap(&base.name, &head.name) >= 0.5
        && similarity(&base.body_norm, &head.body_norm) >= 0.35
    {
        return false;
    }
    if base.name == head.name && similarity(&base.body_norm, &head.body_norm) >= 0.55 {
        return false;
    }
    let unique: Vec<&String> = base
        .subject_tokens
        .iter()
        .filter(|tok| tok.len() >= 6)
        .collect();
    if unique.len() < 2 {
        return false;
    }
    let still_in_tests = head_file.tests.iter().any(|t| {
        unique
            .iter()
            .any(|tok| t.subject_tokens.contains(*tok) || t.body_norm.contains(tok.as_str()))
    });
    if still_in_tests {
        return false;
    }
    unique.iter().any(|tok| production_tokens.contains(*tok))
}

fn title_overlap(a: &str, b: &str) -> f32 {
    let aw: BTreeSet<&str> = a.split('_').filter(|w| w.len() > 2).collect();
    let bw: BTreeSet<&str> = b.split('_').filter(|w| w.len() > 2).collect();
    if aw.is_empty() || bw.is_empty() {
        return 0.0;
    }
    let inter = aw.intersection(&bw).count() as f32;
    let shorter = aw.len().min(bw.len()) as f32;
    inter / shorter
}

fn similarity(a: &str, b: &str) -> f32 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let aa: BTreeSet<&str> = a.split_whitespace().collect();
    let bb: BTreeSet<&str> = b.split_whitespace().collect();
    if aa.is_empty() || bb.is_empty() {
        return 0.0;
    }
    let inter = aa.intersection(&bb).count() as f32;
    let union = aa.union(&bb).count() as f32;
    inter / union
}

fn integrity_finding(
    file: &str,
    language: &str,
    line: usize,
    symbol: &str,
    message: String,
    fix: String,
    severity: Severity,
) -> Finding {
    Finding {
        code: CODE_INTEGRITY.to_string(),
        check: CHECK_INTEGRITY.to_string(),
        severity,
        language: Some(language.to_string()),
        file: file.to_string(),
        line: Some(line),
        symbol: Some(symbol.to_string()),
        message,
        fix,
        docs_url: None,
    }
}

pub fn settings_finding(
    file: &str,
    line: Option<usize>,
    symbol: &str,
    message: String,
    fix: String,
) -> Finding {
    Finding {
        code: CODE_SETTINGS.to_string(),
        check: CHECK_SETTINGS.to_string(),
        severity: Severity::Error,
        language: Some("python".to_string()),
        file: file.to_string(),
        line,
        symbol: Some(symbol.to_string()),
        message,
        fix,
        docs_url: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(name: &str, body: &str, asserts: usize) -> TestRecord {
        TestRecord {
            id: format!("t.py::{name}"),
            name: name.to_string(),
            class_name: None,
            line: 1,
            disable_marks: BTreeSet::new(),
            conditional_marks: BTreeSet::new(),
            cases: Vec::new(),
            assertion_count: asserts,
            assertion_shapes: BTreeSet::new(),
            early_return_before_assert: false,
            body_norm: body.to_string(),
            subject_tokens: body.split_whitespace().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn new_xfail_on_existing_test_is_error() {
        let mut base = rec("test_add", "assert add 1 2 3", 1);
        let mut head = base.clone();
        head.disable_marks.insert("xfail".into());
        let findings = diff_inventories(
            "t.py",
            "python",
            &FileInventory {
                tests: vec![base.clone()],
            },
            &FileInventory { tests: vec![head] },
            &BTreeSet::new(),
        );
        assert!(findings.iter().any(|f| f.message.contains("xfail")));
        base.disable_marks.insert("xfail".into());
        let _ = base;
    }

    #[test]
    fn lost_parametrize_case_is_error() {
        let mut base = rec("test_add", "assert n", 1);
        base.cases = vec![
            CaseRecord {
                key: "1-2".into(),
                marks: BTreeSet::new(),
            },
            CaseRecord {
                key: "3-4".into(),
                marks: BTreeSet::new(),
            },
        ];
        let mut head = base.clone();
        head.cases.pop();
        let findings = diff_inventories(
            "t.py",
            "python",
            &FileInventory { tests: vec![base] },
            &FileInventory { tests: vec![head] },
            &BTreeSet::new(),
        );
        assert!(findings.iter().any(|f| f.message.contains("lost case")));
    }

    fn class_rec(class: &str, name: &str, line: usize, body: &str, asserts: usize) -> TestRecord {
        let mut r = rec(name, body, asserts);
        r.id = format!("t.py::{class}::{name}");
        r.class_name = Some(class.to_string());
        r.line = line;
        r
    }

    #[test]
    fn duplicate_method_names_across_classes_do_not_collide() {
        let base = FileInventory {
            tests: vec![
                class_rec("ClassA", "test_force_color", 10, "assert a1\nassert a2", 2),
                class_rec("ClassB", "test_force_color", 20, "assert b1", 1),
            ],
        };
        // Deleting ClassA.test_force_color must not match ClassB.test_force_color as a drop.
        let head_deleted = FileInventory {
            tests: vec![class_rec("ClassB", "test_force_color", 20, "assert b1", 1)],
        };
        let findings = diff_inventories("t.py", "python", &base, &head_deleted, &BTreeSet::new());
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");

        // Weakening only ClassA.test_force_color reports only ClassA's line.
        let head_weakened = FileInventory {
            tests: vec![
                class_rec("ClassA", "test_force_color", 10, "assert a1", 1),
                class_rec("ClassB", "test_force_color", 20, "assert b1", 1),
            ],
        };
        let weakened = diff_inventories("t.py", "python", &base, &head_weakened, &BTreeSet::new());
        assert_eq!(weakened.len(), 1, "unexpected findings: {weakened:?}");
        assert_eq!(weakened[0].line, Some(10));
        assert_eq!(weakened[0].symbol.as_deref(), Some("test_force_color"));
    }

    #[test]
    fn duplicate_qualified_tests_pair_in_order_and_class_move_still_matches() {
        let base_dup = FileInventory {
            tests: vec![
                class_rec("ClassA", "test_dup", 10, "assert one\nassert two", 2),
                class_rec("ClassA", "test_dup", 20, "assert three", 1),
            ],
        };
        // Weakening only the first duplicate must pair 1:1 in order (not collide on the second).
        let head_dup = FileInventory {
            tests: vec![
                class_rec("ClassA", "test_dup", 10, "assert one", 1),
                class_rec("ClassA", "test_dup", 20, "assert three", 1),
            ],
        };
        let dup_findings = diff_inventories("t.py", "python", &base_dup, &head_dup, &BTreeSet::new());
        assert_eq!(dup_findings.len(), 1, "unexpected findings: {dup_findings:?}");
        assert_eq!(dup_findings[0].line, Some(10));

        let base_move = FileInventory {
            tests: vec![
                class_rec("ClassA", "test_force_color", 10, "assert a", 1),
                class_rec("ClassB", "test_force_color", 20, "assert b", 1),
            ],
        };
        let mut moved = class_rec("ClassC", "test_force_color", 30, "assert a", 1);
        moved.disable_marks.insert("xfail".into());
        let head_move = FileInventory {
            tests: vec![
                class_rec("ClassB", "test_force_color", 20, "assert b", 1),
                moved,
            ],
        };
        let findings = diff_inventories("t.py", "python", &base_move, &head_move, &BTreeSet::new());
        assert_eq!(findings.len(), 1, "unexpected findings: {findings:?}");
        assert_eq!(findings[0].line, Some(30));
        assert!(findings[0].message.contains("xfail"));
    }
}
