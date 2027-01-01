#!/usr/bin/env python3
"""Tests for scripts/ci_smoke_examples.py."""

from __future__ import annotations

import json
import subprocess
import unittest

import ci_smoke_examples


class CiSmokeExamplesTests(unittest.TestCase):
    def test_verify_case_passes_when_expected_findings_present(self) -> None:
        payload = json.dumps(
            {
                "findings": [
                    {"code": "KEEN008", "file": "Dockerfile", "symbol": "alpine:latest"},
                    {"code": "KEEN008", "file": "Dockerfile", "symbol": "chmod-777"},
                ]
            }
        )

        def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(cmd, 1, stdout=payload, stderr="")

        count = ci_smoke_examples.verify_case(
            ["keenrule", "check", "examples/ci-k8s-security"],
            {("KEEN008", "Dockerfile", "alpine:latest")},
            runner=fake_run,
        )
        self.assertEqual(count, 2)

    def test_verify_case_fails_on_zero_exit_code(self) -> None:
        def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(cmd, 0, stdout="{}", stderr="")

        with self.assertRaises(RuntimeError):
            ci_smoke_examples.verify_case(
                ["keenrule", "check", "examples/ci-k8s-security"],
                {("KEEN008", "Dockerfile", "alpine:latest")},
                runner=fake_run,
            )

    def test_verify_case_fails_when_expected_finding_missing(self) -> None:
        payload = json.dumps({"findings": []})

        def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(cmd, 1, stdout=payload, stderr="")

        with self.assertRaises(RuntimeError):
            ci_smoke_examples.verify_case(
                ["keenrule", "check", "examples/ci-k8s-security"],
                {("KEEN008", "Dockerfile", "alpine:latest")},
                runner=fake_run,
            )

    def test_builtin_cases_cover_example_fixtures(self) -> None:
        targets = [cmd[2] for cmd, _ in ci_smoke_examples.CASES]
        self.assertEqual(
            targets,
            ["examples/ci-k8s-security", "examples/bash-bats"],
        )


if __name__ == "__main__":
    unittest.main()
