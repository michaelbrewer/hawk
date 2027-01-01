#!/usr/bin/env python3
"""Fail if any built-in KEEN code is missing or a canonical rule URL anchor breaks."""

from __future__ import annotations

import re
import sys
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SARIF = ROOT / "src" / "sarif.rs"
RULES = ROOT / "website" / "rules.md"
CODE_RE = re.compile(r'"(KEEN\d{3})"\s*=>')
HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
ATTR_ID_RE = re.compile(r"\s*\{[^}]*#([A-Za-z0-9_-]+)[^}]*\}\s*$")
HTML_ID_RE = re.compile(r"""<a\b[^>]*\bid=["']([^"']+)["']""", re.IGNORECASE)

# Public rule-doc anchors referenced by Keenrule Cloud, Agent Fix Prompts, and external links.
# Never change an existing anchor without preserving it via `{ #old-anchor }` or `<a id="old-anchor"></a>`.
CANONICAL_ANCHORS: dict[str, str] = {
    "KEEN001": "keen001-require-tests",
    "KEEN002": "keen002-and-keen003-no-removed-tests",
    "KEEN003": "keen002-and-keen003-no-removed-tests",
    "KEEN004": "keen004-and-keen005-require-assertions",
    "KEEN005": "keen004-and-keen005-require-assertions",
    "KEEN006": "keen006-dead-code",
    "KEEN007": "keen007-no-secrets",
    "KEEN008": "keen008-ci-supply-chain",
    "KEEN009": "keen009-diff-coverage",
    "KEEN010": "keen010-tamper-detection",
    "KEEN011": "keen011-backend-exposure",
    "KEEN012": "keen012-agent-config",
    "KEEN013": "keen013-dependency-review",
    "KEEN014": "keen014-test-integrity",
    "KEEN015": "keen015-test-settings",
    "KEEN016": "keen016-test-special-casing",
    "KEEN017": "keen017-python-analyzers",
    "KEEN018": "keen018-silenced-checks",
    "KEEN020": "keen020-type-escape",
    "KEEN021": "keen021-swallowed-errors",
    "KEEN022": "keen022-over-mocking",
    "KEEN023": "keen023-diff-size",
    "KEEN024": "keen024-strictness-weakening",
    "KEEN025": "keen025-unvalidated-parse",
    "KEEN_PLUGIN": "keen_plugin",
}


def slugify_markdown_heading(text: str) -> str:
    """Match python-markdown's toc.slugify behavior."""
    normalized = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")
    cleaned = re.sub(r"[^\w\s-]", "", normalized).strip().lower()
    return re.sub(r"[-\s]+", "-", cleaned)


def extract_anchors(markdown_text: str) -> set[str]:
    anchors: set[str] = set()
    in_fence = False
    for line in markdown_text.splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        for match in HTML_ID_RE.finditer(line):
            anchors.add(match.group(1))
        heading = HEADING_RE.match(line)
        if not heading:
            continue
        title = heading.group(2)
        explicit = ATTR_ID_RE.search(title)
        if explicit:
            anchors.add(explicit.group(1))
            continue
        slug = slugify_markdown_heading(title)
        if slug:
            anchors.add(slug)
    return anchors


def main() -> int:
    sarif = SARIF.read_text(encoding="utf-8")
    rules = RULES.read_text(encoding="utf-8")
    codes = CODE_RE.findall(sarif)
    if not codes:
        print(f"no built-in KEEN rule codes found in {SARIF}", file=sys.stderr)
        return 1

    unmapped = [code for code in codes if code not in CANONICAL_ANCHORS]
    if unmapped:
        print(
            "scripts/check-site-rules.py is missing canonical anchors for: "
            + ", ".join(unmapped),
            file=sys.stderr,
        )
        return 1

    missing = [code for code in codes if re.search(rf"\b{code}\b", rules) is None]
    if missing:
        print(
            "website/rules.md is missing built-in rule codes: " + ", ".join(missing),
            file=sys.stderr,
        )
        return 1

    anchors = extract_anchors(rules)
    broken = [
        f"{code} (#{anchor})"
        for code, anchor in CANONICAL_ANCHORS.items()
        if anchor not in anchors
    ]
    if broken:
        print(
            "website/rules.md is missing canonical rule URL anchors: "
            + ", ".join(broken),
            file=sys.stderr,
        )
        return 1

    print(
        f"rules reference includes {len(codes)} built-in codes and "
        f"{len(CANONICAL_ANCHORS)} verified URL anchors: {', '.join(codes)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
