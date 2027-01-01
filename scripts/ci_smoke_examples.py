#!/usr/bin/env python3
"""Smoke-test example fixtures against the built hawk binary."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Callable

FindingKey = tuple[str, str, str]

CASES: list[tuple[list[str], set[FindingKey]]] = [
    (
        [
            "./target/debug/hawk",
            "check",
            "examples/ci-k8s-security",
            "--all",
            "--only",
            "ci-supply-chain",
            "--no-cache",
            "--format",
            "json",
        ],
        {
            ("HAWK008", ".github/workflows/ci.yml", "actions/setup-node@v4"),
            ("HAWK008", ".github/workflows/ci.yml", "github.event.pull_request.title"),
            ("HAWK008", ".gitlab-ci.yml", "remote-pipe-shell"),
            ("HAWK008", ".gitlab-ci.yml", "ci-secret-exfiltration"),
            ("HAWK008", "Dockerfile", "alpine:latest"),
            ("HAWK008", "Dockerfile", "chmod-777"),
            ("HAWK008", "deployment.yaml", "privileged"),
            ("HAWK008", "deployment.yaml", "verbs: *"),
        },
    ),
    (
        [
            "./target/debug/hawk",
            "check",
            "examples/bash-bats",
            "--all",
            "--no-cache",
            "--format",
            "json",
        ],
        {
            ("HAWK006", "scripts/deploy.sh", "legacy_cleanup"),
            ("HAWK004", "tests/deploy.bats", "smoke run without assertion"),
        },
    ),
]


def verify_case(
    cmd: list[str],
    expected: set[FindingKey],
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> int:
    proc = runner(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 1:
        raise RuntimeError(f"{cmd} exited {proc.returncode}: {proc.stderr}")
    report = json.loads(proc.stdout)
    got = {(f["code"], f["file"], f["symbol"]) for f in report["findings"]}
    missing = expected - got
    if missing:
        raise RuntimeError(f"{cmd} missing findings: {missing} (got {got})")
    return len(got)


def main() -> int:
    for cmd, expected in CASES:
        count = verify_case(cmd, expected)
        print(f"OK: {cmd[2]} -> {count} findings")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
