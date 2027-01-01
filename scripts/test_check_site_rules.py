#!/usr/bin/env python3
"""Tests for scripts/check-site-rules.py."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "check-site-rules.py"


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


if __name__ == "__main__":
    unittest.main()
