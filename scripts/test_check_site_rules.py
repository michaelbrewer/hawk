#!/usr/bin/env python3
"""Tests for scripts/check-site-rules.py."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "check-site-rules.py"


def load_checker_module():
    spec = importlib.util.spec_from_file_location("check_site_rules", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CheckSiteRulesTests(unittest.TestCase):
    def test_rules_reference_lists_every_builtin_code(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("KEEN001", proc.stdout)
        self.assertIn("KEEN010", proc.stdout)
        self.assertIn("verified URL anchors", proc.stdout)

    def test_checker_fails_when_rules_file_is_missing_a_code(self) -> None:
        rules = ROOT / "website" / "rules.md"
        original = rules.read_text(encoding="utf-8")
        try:
            rules.write_text(original.replace("KEEN010", "KEENXXX"), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(SCRIPT)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("KEEN010", proc.stderr)
        finally:
            rules.write_text(original, encoding="utf-8")

    def test_checker_fails_when_canonical_anchor_breaks(self) -> None:
        rules = ROOT / "website" / "rules.md"
        original = rules.read_text(encoding="utf-8")
        try:
            renamed = original.replace(
                "## KEEN008 — CI supply chain",
                "## KEEN008 — CI/CD supply chain",
                1,
            )
            self.assertNotEqual(renamed, original)
            rules.write_text(renamed, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(SCRIPT)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("keen008-ci-supply-chain", proc.stderr)
        finally:
            rules.write_text(original, encoding="utf-8")

    def test_checker_accepts_explicit_anchor_alias_on_renamed_heading(self) -> None:
        rules = ROOT / "website" / "rules.md"
        original = rules.read_text(encoding="utf-8")
        try:
            aliased = original.replace(
                "## KEEN008 — CI supply chain",
                "## KEEN008 — CI/CD supply chain { #keen008-ci-supply-chain }",
                1,
            )
            self.assertNotEqual(aliased, original)
            rules.write_text(aliased, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(SCRIPT)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
        finally:
            rules.write_text(original, encoding="utf-8")

    def test_parses_canonical_anchors_from_sarif_rs_including_plugin(self) -> None:
        mod = load_checker_module()
        sarif_text = (ROOT / "src" / "sarif.rs").read_text(encoding="utf-8")
        codes = mod.parse_builtin_codes(sarif_text)
        anchors = mod.parse_canonical_anchors(sarif_text)
        self.assertGreater(len(codes), 0)
        self.assertIn("KEEN_PLUGIN", anchors)
        self.assertEqual(len(anchors), len(codes) + 1)
        self.assertEqual(anchors["KEEN002"], "keen002-and-keen003-no-removed-tests")
        self.assertEqual(anchors["KEEN003"], "keen002-and-keen003-no-removed-tests")
        self.assertEqual(anchors["KEEN_PLUGIN"], "keen_plugin")
        self.assertFalse(hasattr(mod, "CANONICAL_ANCHORS"))

    def test_extract_fn_body_ignores_comments_char_literals_and_raw_strings(self) -> None:
        mod = load_checker_module()
        sample = '''
// fn rule_doc_anchor(code: &str) -> Option<&'static str> { "KEEN999" => Some("fake") }
/*
 * pub fn rule_doc_anchor(code: &str) -> Option<&'static str> {
 *     /* nested */ "KEEN998" => Some("fake2")
 * }
 */
pub(crate) fn rule_doc_anchor(code: &str) -> Option<&'static str> {
    let _open = '{';
    let _raw = r#"}"#;
    match code {
        // "KEEN997" => Some("commented-out"),
        "KEEN001" => Some("keen001-require-tests"),
        "KEEN_PLUGIN" => Some("keen_plugin"),
        _ => None,
    }
}
'''
        anchors = mod.parse_canonical_anchors(sample)
        self.assertEqual(
            anchors,
            {
                "KEEN001": "keen001-require-tests",
                "KEEN_PLUGIN": "keen_plugin",
            },
        )


if __name__ == "__main__":
    unittest.main()
