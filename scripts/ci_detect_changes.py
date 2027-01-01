#!/usr/bin/env python3
"""Classify changed paths in GitHub Actions to decide whether the Rust test matrix runs."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

DOCS_PREFIXES = ("website/", "docs/", "overrides/", ".github/ISSUE_TEMPLATE/")
DOCS_FILES = frozenset(
    {
        "AGENTS.md",
        "CHANGELOG.md",
        "CODING_STANDARDS.md",
        "CONTRIBUTING.md",
        "LICENSE",
        "README.md",
        "ROADMAP.md",
        "SECURITY.md",
        "zensical.toml",
        "examples/README.md",
        "editors/vscode/README.md",
        ".github/workflows/docs.yml",
        ".github/workflows/docs-ci.yml",
        "scripts/check-site-rules.py",
        "scripts/test_check_site_rules.py",
    }
)


def git(*args: str, cwd: Path | None = None) -> bytes | None:
    proc = subprocess.run(["git", *args], cwd=cwd, capture_output=True, check=False)
    return proc.stdout if proc.returncode == 0 else None


def changed_files(
    event_name: str,
    base_ref: str,
    before_sha: str,
    head_sha: str,
    cwd: Path | None = None,
) -> list[str]:
    head = head_sha or "HEAD"
    diff: bytes | None = None
    if event_name == "pull_request" and base_ref and ".." not in base_ref:
        base = git("merge-base", f"refs/remotes/origin/{base_ref}", "HEAD", cwd=cwd)
        if base:
            diff = git(
                "diff",
                "--name-only",
                "--no-renames",
                "-z",
                base.decode().strip(),
                "HEAD",
                "--",
                cwd=cwd,
            )
    elif (
        event_name == "push"
        and before_sha
        and before_sha != "0" * 40
        and git("cat-file", "-e", f"{before_sha}^{{commit}}", cwd=cwd) is not None
    ):
        diff = git(
            "diff",
            "--name-only",
            "--no-renames",
            "-z",
            before_sha,
            head,
            "--",
            cwd=cwd,
        )

    if diff is None:
        return []
    try:
        return [p.decode("utf-8") for p in diff.split(b"\0") if p]
    except UnicodeDecodeError:
        return []


def should_run_rust(files: list[str]) -> tuple[bool, list[str]]:
    triggers = [
        path
        for path in files
        if path not in DOCS_FILES and not path.startswith(DOCS_PREFIXES)
    ]
    return (not files) or bool(triggers), triggers


def main() -> int:
    files = changed_files(
        event_name=os.environ.get("EVENT_NAME", ""),
        base_ref=os.environ.get("BASE_REF", ""),
        before_sha=os.environ.get("BEFORE_SHA", ""),
        head_sha=os.environ.get("HEAD_SHA", ""),
    )
    run_rust, triggers = should_run_rust(files)
    value = "true" if run_rust else "false"
    print(f"rust={value} files={len(files)} triggers={triggers[:5]}")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        out.write(f"rust={value}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
