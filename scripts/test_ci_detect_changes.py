#!/usr/bin/env python3
"""Tests for scripts/ci_detect_changes.py."""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent


def _load_module(name: str):
    path = SCRIPTS_DIR / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ci_detect_changes = _load_module("ci_detect_changes")


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_repo(repo: Path) -> str:
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test")
    (repo / "README.md").write_text("# demo\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "init")
    return _git(repo, "rev-parse", "HEAD")


class CiDetectChangesTests(unittest.TestCase):
    def test_docs_only_paths_skip_rust_matrix(self) -> None:
        run_rust, triggers = ci_detect_changes.should_run_rust(
            [
                "README.md",
                "website/rules.md",
                "docs/adr/0001-example.md",
                ".github/workflows/docs-ci.yml",
                "scripts/check-site-rules.py",
            ]
        )
        self.assertFalse(run_rust)
        self.assertEqual(triggers, [])

    def test_code_and_ci_paths_trigger_rust_matrix(self) -> None:
        run_rust, triggers = ci_detect_changes.should_run_rust(
            [
                "website/rules.md",
                "scripts/ci_detect_changes.py",
                ".github/workflows/ci.yml",
            ]
        )
        self.assertTrue(run_rust)
        self.assertEqual(
            triggers,
            ["scripts/ci_detect_changes.py", ".github/workflows/ci.yml"],
        )

    def test_empty_file_list_fails_open(self) -> None:
        run_rust, triggers = ci_detect_changes.should_run_rust([])
        self.assertTrue(run_rust)
        self.assertEqual(triggers, [])

    def test_push_and_pr_git_diff_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            base_sha = _init_repo(repo)
            _git(repo, "update-ref", "refs/remotes/origin/main", base_sha)

            (repo / "website").mkdir()
            (repo / "website" / "rules.md").write_text("# rules\n", encoding="utf-8")
            _git(repo, "add", "website/rules.md")
            _git(repo, "commit", "-m", "docs change")
            docs_sha = _git(repo, "rev-parse", "HEAD")

            self.assertEqual(
                ci_detect_changes.changed_files("push", "", base_sha, docs_sha, cwd=repo),
                ["website/rules.md"],
            )
            self.assertEqual(
                ci_detect_changes.changed_files("pull_request", "main", "", "", cwd=repo),
                ["website/rules.md"],
            )
            self.assertEqual(
                ci_detect_changes.changed_files("pull_request", "../main", "", "", cwd=repo),
                [],
            )
            self.assertEqual(
                ci_detect_changes.changed_files("push", "", "0" * 40, docs_sha, cwd=repo),
                [],
            )

            output_file = repo / "github_output.txt"
            env = {
                **os.environ,
                "EVENT_NAME": "push",
                "BASE_REF": "",
                "BEFORE_SHA": base_sha,
                "HEAD_SHA": docs_sha,
                "GITHUB_OUTPUT": str(output_file),
            }
            proc = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "ci_detect_changes.py")],
                cwd=repo,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(output_file.read_text(encoding="utf-8"), "rust=false\n")


if __name__ == "__main__":
    unittest.main()
