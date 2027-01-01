use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::report::{Finding, Severity};

/// Normalized line-coverage map keyed by forward-slash file path.
///
/// Inner maps store 1-based line numbers to execution hit counts
/// (`0` = uncovered executable line, `> 0` = covered).
#[derive(Debug, Clone, Default)]
pub struct CoverageMap {
    pub files: HashMap<String, BTreeMap<usize, u64>>,
}

impl CoverageMap {
    /// Looks up coverage for `rel_path` by exact normalized path, then by
    /// suffix match (`/{rel_path}`), resolving absolute paths from LCOV,
    /// Cobertura, or JaCoCo package paths against repo-relative paths.
    pub fn lookup_file(&self, rel_path: &str) -> Option<&BTreeMap<usize, u64>> {
        let replaced = rel_path.trim().replace('\\', "/");
        let trimmed = strip_dot_slash(&replaced);
        if trimmed.is_empty() {
            return None;
        }
        if let Some(lines) = self.files.get(trimmed) {
            return Some(lines);
        }

        let norm = trimmed.trim_start_matches('/');
        if norm.is_empty() {
            return None;
        }
        if let Some(lines) = self.files.get(norm) {
            return Some(lines);
        }

        let suffix = format!("/{norm}");
        if let Some((_, lines)) = self
            .files
            .iter()
            .filter(|(k, _)| k.ends_with(&suffix))
            .min_by_key(|(k, _)| (k.len(), k.as_str()))
        {
            return Some(lines);
        }

        // shortcut: reverse suffix match resolves JaCoCo `pkg/File.java` against `src/main/java/pkg/File.java`,
        // but can collide if two monorepo packages share the same relative path without absolute paths in the report.
        self.files
            .iter()
            .filter(|(k, _)| k.contains('/') && norm.ends_with(&format!("/{k}")))
            .max_by_key(|(k, _)| (k.len(), k.as_str()))
            .map(|(_, lines)| lines)
    }
}

/// Parses an LCOV, Cobertura XML, or JaCoCo XML coverage report by auto-detecting its format.
pub fn parse_coverage(content: &str) -> Result<CoverageMap, String> {
    let trimmed = content.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err("coverage report is empty".to_string());
    }

    let map = if has_xml_root(trimmed, "<report") {
        parse_jacoco(trimmed)?
    } else if has_xml_root(trimmed, "<coverage") {
        parse_cobertura(trimmed)?
    } else if trimmed.lines().any(|l| l.trim_start().starts_with("SF:")) {
        parse_lcov(trimmed)?
    } else {
        return Err(
            "unrecognized coverage format (expected LCOV, Cobertura XML, or JaCoCo XML)"
                .to_string(),
        );
    };

    if map.files.is_empty() {
        return Err("coverage report contains no executable line records".to_string());
    }
    Ok(map)
}

/// Reads and parses a coverage report file from disk.
pub fn parse_coverage_file(path: &Path) -> Result<CoverageMap, String> {
    let content = fs::read_to_string(path)
        .map_err(|e| format!("failed to read coverage file {}: {e}", path.display()))?;
    parse_coverage(&content).map_err(|e| format!("{}: {e}", path.display()))
}

/// Parses `git diff -U0` output into 1-based added/modified line numbers per normalized file path.
pub fn parse_unified_diff_added_lines(diff_text: &str) -> HashMap<String, BTreeSet<usize>> {
    let mut added: HashMap<String, BTreeSet<usize>> = HashMap::new();
    let mut current_file: Option<String> = None;
    let mut next_new_line: usize = 0;
    let mut remaining_new_lines: usize = 0;

    for raw_line in diff_text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if remaining_new_lines > 0 {
            if line.starts_with('+') {
                if let Some(ref file) = current_file
                    && next_new_line > 0
                {
                    added.entry(file.clone()).or_default().insert(next_new_line);
                }
                next_new_line += 1;
                remaining_new_lines -= 1;
                continue;
            } else if line.starts_with(' ') {
                next_new_line += 1;
                remaining_new_lines -= 1;
                continue;
            } else if line.starts_with('-') || line.starts_with('\\') {
                continue;
            } else {
                // Truncated hunk fallback: fall through to header parsing.
                remaining_new_lines = 0;
            }
        }

        if line.starts_with("diff --git ") {
            current_file = None;
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            let target = rest.split('\t').next().unwrap_or(rest).trim();
            if target == "/dev/null" {
                current_file = None;
            } else {
                let rel = target.strip_prefix("b/").unwrap_or(target);
                let norm = normalize_path(rel);
                current_file = (!norm.is_empty()).then_some(norm);
            }
        } else if line.starts_with("@@ ")
            && let Some((start, count)) = parse_hunk_new_range(line)
        {
            next_new_line = start;
            remaining_new_lines = count;
        }
    }

    added
}

/// Evaluates diff coverage for a single file and emits `KEEN009` if below `min_pct`.
pub fn evaluate_file_diff_coverage(
    rel_path: &str,
    added_lines: &BTreeSet<usize>,
    coverage: &CoverageMap,
    min_pct: f64,
) -> Option<Finding> {
    let file_cov = coverage.lookup_file(rel_path)?;
    let mut covered = 0usize;
    let mut uncovered_lines = Vec::new();

    for &line in added_lines {
        if let Some(&hits) = file_cov.get(&line) {
            if hits > 0 {
                covered += 1;
            } else {
                uncovered_lines.push(line);
            }
        }
    }

    let total = covered + uncovered_lines.len();
    if total == 0 {
        return None;
    }

    let pct = (covered as f64 / total as f64) * 100.0;
    if pct >= min_pct {
        return None;
    }

    let preview: Vec<String> = uncovered_lines
        .iter()
        .take(10)
        .map(ToString::to_string)
        .collect();
    let lines_display = if uncovered_lines.len() > 10 {
        format!(
            "{} (+{} more)",
            preview.join(", "),
            uncovered_lines.len() - 10
        )
    } else {
        preview.join(", ")
    };

    Some(Finding {
        code: "KEEN009".to_string(),
        check: "diff-coverage".to_string(),
        severity: Severity::Error,
        language: None,
        file: rel_path.to_string(),
        line: uncovered_lines.first().copied(),
        symbol: Some(format!("{pct:.0}%<{min_pct:.0}%")),
        message: format!(
            "diff coverage {covered}/{total} ({pct:.1}%) is below threshold {min_pct:.0}%; uncovered lines: {lines_display}"
        ),
        fix: format!(
            "Add tests that execute uncovered line(s) {lines_display} in `{rel_path}`, regenerate the coverage report, and re-run `keenrule check --coverage <path>`."
        ),
        docs_url: None,
    })
}

/// Runs `git diff -U0` and emits `KEEN009` findings for changed files below `min_pct` line coverage.
pub fn check_diff_coverage(
    root: &Path,
    git_root: Option<&Path>,
    base_ref: &str,
    staged: bool,
    coverage: &CoverageMap,
    min_pct: f64,
) -> Vec<Finding> {
    let Some(git_root) = git_root else {
        return Vec::new();
    };

    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(git_root)
        .args(["-c", "core.quotepath=false", "diff", "-U0"]);
    if staged {
        cmd.arg("--cached");
    }
    cmd.arg(base_ref);

    let Ok(out) = cmd.output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }

    let sub_prefix = compute_sub_prefix(root, git_root);
    let diff_text = String::from_utf8_lossy(&out.stdout);
    let added_by_file: BTreeMap<String, BTreeSet<usize>> =
        parse_unified_diff_added_lines(&diff_text)
            .into_iter()
            .collect();

    let mut findings = Vec::new();
    for (git_rel, added_lines) in added_by_file {
        let rel_path = if sub_prefix.is_empty() {
            git_rel.as_str()
        } else if let Some(stripped) = git_rel.strip_prefix(&sub_prefix) {
            stripped
        } else {
            continue;
        };

        if let Some(finding) =
            evaluate_file_diff_coverage(rel_path, &added_lines, coverage, min_pct)
        {
            findings.push(finding);
        }
    }
    findings
}

fn compute_sub_prefix(root: &Path, git_root: &Path) -> String {
    if let Ok(p) = root.strip_prefix(git_root) {
        return format_sub_prefix(p);
    }
    // Fallback handles symlinked paths (e.g. macOS /var vs /private/var).
    if let (Ok(canon_root), Ok(canon_git)) = (root.canonicalize(), git_root.canonicalize())
        && let Ok(p) = canon_root.strip_prefix(&canon_git)
    {
        return format_sub_prefix(p);
    }
    String::new()
}

fn format_sub_prefix(rel: &Path) -> String {
    let norm = normalize_path(&rel.to_string_lossy());
    if norm.is_empty() || norm == "." {
        String::new()
    } else {
        format!("{}/", norm.trim_end_matches('/'))
    }
}

fn has_xml_root(content: &str, needle: &str) -> bool {
    let mut from = 0;
    while let Some(offset) = content[from..].find(needle) {
        let pos = from + offset;
        let after = pos + needle.len();
        if let Some(next_ch) = content[after..].chars().next()
            && (next_ch.is_whitespace() || next_ch == '>' || next_ch == '/')
        {
            return true;
        }
        from = after;
    }
    false
}

fn parse_lcov(content: &str) -> Result<CoverageMap, String> {
    let mut map = CoverageMap::default();
    let mut current_file: Option<String> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if let Some(path) = line.strip_prefix("SF:") {
            let norm = normalize_path(path);
            current_file = (!norm.is_empty()).then_some(norm);
        } else if let Some(rest) = line.strip_prefix("DA:") {
            if let Some(ref file) = current_file {
                let mut parts = rest.split(',');
                if let (Some(line_s), Some(hits_s)) = (parts.next(), parts.next())
                    && let (Ok(line_no), Ok(hits)) =
                        (line_s.trim().parse::<usize>(), hits_s.trim().parse::<u64>())
                {
                    record_hit(&mut map, file, line_no, hits);
                }
            }
        } else if line == "end_of_record" {
            current_file = None;
        }
    }

    Ok(map)
}

fn parse_cobertura(content: &str) -> Result<CoverageMap, String> {
    let mut map = CoverageMap::default();
    let mut sources: Vec<String> = Vec::new();
    let mut source_start: Option<usize> = None;
    let mut current_file: Option<String> = None;

    for_each_xml_tag(content, |tag| {
        if tag.name == "source" {
            if tag.is_close {
                if let Some(start) = source_start.take() {
                    let text = normalize_path(&unescape_xml(&content[start..tag.start]));
                    let cleaned = text.trim_end_matches('/');
                    if !cleaned.is_empty() && cleaned != "." {
                        sources.push(cleaned.to_string());
                    }
                }
            } else if !tag.is_self_close {
                source_start = Some(tag.end);
            }
        } else if tag.name == "class" {
            if tag.is_close {
                current_file = None;
            } else if !tag.is_self_close {
                current_file = xml_attr(tag.attrs, "filename")
                    .map(|raw| resolve_cobertura_path(&sources, &unescape_xml(raw)))
                    .filter(|p| !p.is_empty());
            }
        } else if tag.name == "line"
            && !tag.is_close
            && let Some(ref file) = current_file
            && let (Some(num_s), Some(hits_s)) = (
                xml_attr(tag.attrs, "number"),
                xml_attr(tag.attrs, "hits"),
            )
            && let (Ok(line_no), Ok(hits)) = (num_s.parse::<usize>(), hits_s.parse::<u64>())
        {
            record_hit(&mut map, file, line_no, hits);
        }
    })?;

    Ok(map)
}

fn resolve_cobertura_path(sources: &[String], raw_filename: &str) -> String {
    let norm = normalize_path(raw_filename);
    if norm.is_empty() || sources.len() != 1 || is_abs_path(&norm) {
        return norm;
    }
    let src = &sources[0];
    if norm.starts_with(&format!("{src}/")) {
        norm
    } else {
        format!("{src}/{norm}")
    }
}

fn parse_jacoco(content: &str) -> Result<CoverageMap, String> {
    let mut map = CoverageMap::default();
    let mut current_package: Option<String> = None;
    let mut current_file: Option<String> = None;

    for_each_xml_tag(content, |tag| {
        if tag.name == "package" {
            if tag.is_close {
                current_package = None;
                current_file = None;
            } else if !tag.is_self_close {
                current_package = xml_attr(tag.attrs, "name")
                    .map(|raw| normalize_path(&unescape_xml(raw)))
                    .map(|s| s.trim_matches('/').to_string());
            }
        } else if tag.name == "sourcefile" {
            if tag.is_close {
                current_file = None;
            } else if !tag.is_self_close {
                current_file = xml_attr(tag.attrs, "name").map(|raw| {
                    let name = normalize_path(&unescape_xml(raw));
                    match current_package.as_deref().filter(|p| !p.is_empty()) {
                        Some(pkg) => format!("{pkg}/{name}"),
                        None => name,
                    }
                });
            }
        } else if tag.name == "line"
            && !tag.is_close
            && let Some(ref file) = current_file
            && let (Some(nr_s), Some(ci_s)) =
                (xml_attr(tag.attrs, "nr"), xml_attr(tag.attrs, "ci"))
            && let (Ok(line_no), Ok(ci)) = (nr_s.parse::<usize>(), ci_s.parse::<u64>())
        {
            record_hit(&mut map, file, line_no, ci);
        }
    })?;

    Ok(map)
}

fn record_hit(map: &mut CoverageMap, file: &str, line: usize, hits: u64) {
    if line == 0 || file.is_empty() {
        return;
    }
    let entry = map
        .files
        .entry(file.to_string())
        .or_default()
        .entry(line)
        .or_insert(0);
    if hits > *entry {
        *entry = hits;
    }
}

fn parse_hunk_new_range(header: &str) -> Option<(usize, usize)> {
    let body = header.strip_prefix("@@ ")?;
    let end = body.find(" @@")?;
    let range_part = &body[..end];
    let plus_part = range_part
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix('+'))?;
    if let Some((start_s, count_s)) = plus_part.split_once(',') {
        Some((start_s.parse().ok()?, count_s.parse().ok()?))
    } else {
        Some((plus_part.parse().ok()?, 1))
    }
}

fn normalize_path(raw: &str) -> String {
    strip_dot_slash(&raw.trim().replace('\\', "/")).to_string()
}

fn strip_dot_slash(mut path: &str) -> &str {
    while let Some(rest) = path.strip_prefix("./") {
        path = rest;
    }
    path
}

fn is_abs_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    path.starts_with('/')
        || (bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/')
}

struct XmlTag<'a> {
    name: &'a str,
    attrs: &'a str,
    is_close: bool,
    is_self_close: bool,
    start: usize,
    end: usize,
}

fn for_each_xml_tag(xml: &str, mut f: impl FnMut(XmlTag<'_>)) -> Result<(), String> {
    let bytes = xml.as_bytes();
    let mut i = 0;

    while let Some(offset) = xml[i..].find('<') {
        let start = i + offset;
        let rest = &xml[start..];

        if rest.starts_with("<!--") {
            let end_offset = rest
                .find("-->")
                .ok_or_else(|| "unclosed XML comment".to_string())?;
            i = start + end_offset + 3;
            continue;
        }
        if rest.starts_with("<?") {
            let end_offset = rest
                .find("?>")
                .ok_or_else(|| "unclosed XML processing instruction".to_string())?;
            i = start + end_offset + 2;
            continue;
        }
        if rest.starts_with("<![CDATA[") {
            let end_offset = rest
                .find("]]>")
                .ok_or_else(|| "unclosed XML CDATA section".to_string())?;
            i = start + end_offset + 3;
            continue;
        }
        if rest.starts_with("<!") {
            let mut j = start + 2;
            let mut in_bracket = false;
            let mut quote: Option<u8> = None;
            let mut found = None;
            while j < bytes.len() {
                let b = bytes[j];
                match quote {
                    Some(q) if b == q => quote = None,
                    Some(_) => {}
                    None if b == b'"' || b == b'\'' => quote = Some(b),
                    None if b == b'[' => in_bracket = true,
                    None if b == b']' => in_bracket = false,
                    None if b == b'>' && !in_bracket => {
                        found = Some(j);
                        break;
                    }
                    None => {}
                }
                j += 1;
            }
            let close = found.ok_or_else(|| "unclosed XML declaration".to_string())?;
            i = close + 1;
            continue;
        }

        let mut j = start + 1;
        let mut quote: Option<u8> = None;
        let mut close = None;
        while j < bytes.len() {
            let b = bytes[j];
            match quote {
                Some(q) if b == q => quote = None,
                Some(_) => {}
                None if b == b'"' || b == b'\'' => quote = Some(b),
                None if b == b'>' => {
                    close = Some(j);
                    break;
                }
                None => {}
            }
            j += 1;
        }
        let end_gt = close.ok_or_else(|| "unclosed XML tag".to_string())?;
        let inner = xml[start + 1..end_gt].trim();
        let (is_close, is_self_close, name, attrs) = if let Some(after_slash) = inner.strip_prefix('/')
        {
            let name = after_slash
                .split_whitespace()
                .next()
                .unwrap_or_default();
            (true, false, name, "")
        } else {
            let (body, self_close) = match inner.strip_suffix('/') {
                Some(trimmed) => (trimmed.trim_end(), true),
                None => (inner, false),
            };
            let (name, attrs) = body
                .split_once(char::is_whitespace)
                .map_or((body, ""), |(n, a)| (n, a.trim()));
            (false, self_close, name, attrs)
        };

        if !name.is_empty() {
            f(XmlTag {
                name,
                attrs,
                is_close,
                is_self_close,
                start,
                end: end_gt + 1,
            });
        }
        i = end_gt + 1;
    }

    Ok(())
}

fn xml_attr<'a>(attrs: &'a str, target: &str) -> Option<&'a str> {
    let bytes = attrs.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key = &attrs[key_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let quote = bytes[i];
        if quote != b'"' && quote != b'\'' {
            continue;
        }
        let val_start = i + 1;
        let Some(rel_end) = attrs[val_start..].find(quote as char) else {
            break;
        };
        let val = &attrs[val_start..val_start + rel_end];
        if key == target {
            return Some(val);
        }
        i = val_start + rel_end + 1;
    }

    None
}

fn unescape_xml(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lcov_with_absolute_lookup_and_shard_merge() {
        let lcov = "\
TN:unit
SF:/abs/path/to/repo/src/app.py
DA:1,0
DA:2,3
DA:5,0
end_of_record
TN:integration
SF:/abs/path/to/repo/src/app.py
DA:1,2
DA:5,0
end_of_record
";
        let cov = parse_coverage(lcov).expect("valid lcov");
        let lines = cov.lookup_file("src/app.py").expect("suffix match");
        assert_eq!(lines.get(&1), Some(&2));
        assert_eq!(lines.get(&2), Some(&3));
        assert_eq!(lines.get(&5), Some(&0));
        assert!(cov.lookup_file("other/app.py").is_none());
    }

    #[test]
    fn parses_cobertura_xml_pytest_cov_style() {
        let xml = r#"<?xml version="1.0" ?>
<coverage version="7.6" line-rate="0.5">
  <sources>
    <source>/repo/src</source>
  </sources>
  <packages>
    <package name="pkg">
      <classes>
        <class name="service.py" filename="pkg/service.py">
          <lines>
            <line number="10" hits="1"/>
            <line number="11" hits="0"/>
            <line number="12" hits="4"/>
          </lines>
        </class>
      </classes>
    </package>
  </packages>
</coverage>"#;
        let cov = parse_coverage(xml).expect("valid cobertura");
        let lines = cov
            .lookup_file("src/pkg/service.py")
            .expect("source-joined suffix match");
        assert_eq!(lines.get(&10), Some(&1));
        assert_eq!(lines.get(&11), Some(&0));
        assert_eq!(lines.get(&12), Some(&4));
    }

    #[test]
    fn parses_jacoco_xml_maven_gradle_style() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "report.dtd">
<report name="demo">
  <package name="com/example/billing">
    <sourcefile name="Invoice.java">
      <line nr="20" mi="0" ci="3" mb="0" cb="0"/>
      <line nr="21" mi="4" ci="0" mb="0" cb="0"/>
      <line nr="22" mi="1" ci="2" mb="0" cb="0"/>
    </sourcefile>
  </package>
</report>"#;
        let cov = parse_coverage(xml).expect("valid jacoco");
        let pkg_lines = cov
            .lookup_file("com/example/billing/Invoice.java")
            .expect("exact jacoco path");
        assert_eq!(pkg_lines.get(&20), Some(&3));
        assert_eq!(pkg_lines.get(&21), Some(&0));
        assert_eq!(pkg_lines.get(&22), Some(&2));

        let maven_lines = cov
            .lookup_file("src/main/java/com/example/billing/Invoice.java")
            .expect("maven src root match");
        assert_eq!(maven_lines.get(&21), Some(&0));
    }

    #[test]
    fn rejects_empty_unrecognized_and_corrupt_reports() {
        assert!(parse_coverage("   \n  ").is_err());
        assert!(parse_coverage("hello world").is_err());
        assert!(parse_coverage("<coverage version=\"1.0\"").is_err());
        assert!(parse_coverage("<report name=\"empty\"></report>").is_err());
    }

    #[test]
    fn parses_unified_diff_multi_file_and_single_line_hunks() {
        let diff = "\
diff --git a/src/a.py b/src/a.py
--- a/src/a.py
+++ b/src/a.py
@@ -1,2 +1 @@
-old1
-old2
+single_replacement
@@ -10,0 +11,2 @@
+added_11
+++ inc
@@ -20,3 +22,0 @@
-del1
-del2
-del3
diff --git a/src/deleted.py b/src/deleted.py
--- a/src/deleted.py
+++ /dev/null
@@ -1,2 +0,0 @@
-gone1
-gone2
diff --git a/src/b.rs b/src/b.rs
--- a/src/b.rs
+++ b/src/b.rs\t
@@ -5 +5,2 @@
-old
+new5
+new6
";
        let added = parse_unified_diff_added_lines(diff);
        assert_eq!(
            added.get("src/a.py"),
            Some(&BTreeSet::from([1, 11, 12]))
        );
        assert!(!added.contains_key("src/deleted.py"));
        assert_eq!(added.get("src/b.rs"), Some(&BTreeSet::from([5, 6])));
    }

    #[test]
    fn evaluate_file_diff_coverage_passes_at_threshold_and_emits_keen009_below() {
        let lcov = "\
SF:/repo/src/lib.rs
DA:1,1
DA:2,1
DA:3,1
DA:4,1
DA:5,0
DA:6,0
end_of_record
";
        let cov = parse_coverage(lcov).expect("valid lcov");

        // 4/5 = 80.0% >= 80.0% -> pass
        let passing_lines = BTreeSet::from([1, 2, 3, 4, 5, 99]);
        assert!(evaluate_file_diff_coverage("src/lib.rs", &passing_lines, &cov, 80.0).is_none());

        // 4/6 = 66.7% < 80.0% -> KEEN009 with exact uncovered lines [5, 6]
        let failing_lines = BTreeSet::from([1, 2, 3, 4, 5, 6, 99]);
        let finding = evaluate_file_diff_coverage("src/lib.rs", &failing_lines, &cov, 80.0)
            .expect("expected KEEN009");
        assert_eq!(finding.code, "KEEN009");
        assert_eq!(finding.check, "diff-coverage");
        assert_eq!(finding.severity, Severity::Error);
        assert_eq!(finding.file, "src/lib.rs");
        assert_eq!(finding.line, Some(5));
        assert_eq!(finding.symbol.as_deref(), Some("67%<80%"));
        assert!(finding.message.contains("4/6 (66.7%)"));
        assert!(finding.message.contains("5, 6"));
        assert!(finding.fix.contains("5, 6"));
        assert!(finding.fix.contains("keenrule check --coverage <path>"));

        let many_lcov = (1..=12)
            .map(|n| format!("DA:{n},0"))
            .collect::<Vec<_>>()
            .join("\n");
        let many_cov = parse_coverage(&format!("SF:src/many.rs\n{many_lcov}\nend_of_record\n"))
            .expect("valid lcov");
        let many_added: BTreeSet<usize> = (1..=12).collect();
        let truncated = evaluate_file_diff_coverage("src/many.rs", &many_added, &many_cov, 80.0)
            .expect("expected KEEN009");
        assert!(truncated.message.contains("(+2 more)"));
    }
}
