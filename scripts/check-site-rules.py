#!/usr/bin/env python3
"""Fail if a built-in KEEN rule code from src/sarif.rs is missing in website/rules.md."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SARIF = ROOT / "src" / "sarif.rs"
RULES = ROOT / "website" / "rules.md"
CODE_RE = re.compile(r'"(KEEN\d{3})"\s*=>')


def main() -> int:
    sarif = SARIF.read_text(encoding="utf-8")
    rules = RULES.read_text(encoding="utf-8")
    codes = CODE_RE.findall(sarif)
    if not codes:
        print(f"no built-in KEEN rule codes found in {SARIF}", file=sys.stderr)
        return 1

    missing = [code for code in codes if re.search(rf"\b{code}\b", rules) is None]
    if missing:
        print(
            "website/rules.md is missing built-in rule codes: " + ", ".join(missing),
            file=sys.stderr,
        )
        return 1

    print(f"rules reference includes {len(codes)} built-in codes: {', '.join(codes)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
