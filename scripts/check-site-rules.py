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
ANCHOR_ARM_RE = re.compile(
    r'((?:"(?:KEEN\d{3}|KEEN_PLUGIN)"\s*\|\s*)*"(?:KEEN\d{3}|KEEN_PLUGIN)")\s*=>\s*Some\(\s*"([^"]+)"\s*\)',
    re.DOTALL,
)
ARM_CODE_RE = re.compile(r'"(KEEN\d{3}|KEEN_PLUGIN)"')
HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
ATTR_ID_RE = re.compile(r"\s*\{[^}]*#([A-Za-z0-9_-]+)[^}]*\}\s*$")
HTML_ID_RE = re.compile(r"""<a\b[^>]*\bid=["']([^"']+)["']""", re.IGNORECASE)


def _match_raw_string(source: str, idx: int) -> int | None:
    """If `source[idx:]` starts a Rust raw string (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`), return end index."""
    n = len(source)
    pos = idx
    if source[pos] in ("b", "c") and pos + 1 < n and source[pos + 1] == "r":
        pos += 2
    elif source[pos] == "r":
        pos += 1
    else:
        return None
    if idx > 0 and (source[idx - 1].isalnum() or source[idx - 1] == "_"):
        return None
    hashes = 0
    while pos < n and source[pos] == "#":
        hashes += 1
        pos += 1
    if pos >= n or source[pos] != '"':
        return None
    closing = '"' + ("#" * hashes)
    end = source.find(closing, pos + 1)
    return n if end == -1 else end + len(closing)


def _match_char_literal(source: str, idx: int) -> int | None:
    """If `source[idx:]` starts a Rust char/byte-char literal (not a lifetime), return end index."""
    n = len(source)
    pos = idx
    if source[pos] == "b" and pos + 1 < n and source[pos + 1] == "'":
        if idx > 0 and (source[idx - 1].isalnum() or source[idx - 1] == "_"):
            return None
        pos += 1
    elif source[pos] != "'":
        return None
    if pos + 2 >= n:
        return None
    if source[pos + 1] == "\\":
        cur = pos + 2
        if cur < n:
            cur += 1
        while cur < n and source[cur] != "'" and source[cur] != "\n":
            cur += 1
        return cur + 1 if cur < n and source[cur] == "'" else None
    if source[pos + 1] != "'" and source[pos + 1] != "\n" and source[pos + 2] == "'":
        return pos + 3
    return None


def _match_string_literal(source: str, idx: int) -> int | None:
    """If `source[idx:]` starts a regular or byte/c string literal, return end index."""
    n = len(source)
    pos = idx
    if source[pos] in ("b", "c") and pos + 1 < n and source[pos + 1] == '"':
        if idx > 0 and (source[idx - 1].isalnum() or source[idx - 1] == "_"):
            return None
        pos += 1
    elif source[pos] != '"':
        return None
    cur = pos + 1
    while cur < n:
        ch = source[cur]
        if ch == "\\":
            cur += 2
            continue
        if ch == '"':
            return cur + 1
        cur += 1
    return n


def strip_rust_comments(source: str) -> str:
    """Strip `//` and nested `/* ... */` comments while preserving strings, raw strings, char literals, and newlines."""
    out: list[str] = []
    n = len(source)
    idx = 0
    while idx < n:
        ch = source[idx]
        if ch == "/" and idx + 1 < n and source[idx + 1] == "/":
            idx += 2
            while idx < n and source[idx] != "\n":
                idx += 1
            continue
        if ch == "/" and idx + 1 < n and source[idx + 1] == "*":
            depth = 1
            idx += 2
            while idx < n and depth > 0:
                if source[idx] == "/" and idx + 1 < n and source[idx + 1] == "*":
                    depth += 1
                    idx += 2
                elif source[idx] == "*" and idx + 1 < n and source[idx + 1] == "/":
                    depth -= 1
                    idx += 2
                else:
                    if source[idx] == "\n":
                        out.append("\n")
                    idx += 1
            out.append(" ")
            continue
        end = _match_raw_string(source, idx)
        if end is not None:
            out.append(source[idx:end])
            idx = end
            continue
        end = _match_string_literal(source, idx)
        if end is not None:
            out.append(source[idx:end])
            idx = end
            continue
        end = _match_char_literal(source, idx)
        if end is not None:
            out.append(source[idx:end])
            idx = end
            continue
        out.append(ch)
        idx += 1
    return "".join(out)


def extract_fn_body(source: str, fn_name: str) -> str:
    """Return the brace-delimited body of `fn <fn_name>(...)` from comment-stripped Rust source."""
    cleaned = strip_rust_comments(source)
    match = re.search(
        rf"^[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?fn[ \t]+{re.escape(fn_name)}\b",
        cleaned,
        re.MULTILINE,
    )
    if not match:
        return ""
    n = len(cleaned)
    idx = match.end()
    open_brace = -1
    while idx < n:
        end = (
            _match_raw_string(cleaned, idx)
            or _match_string_literal(cleaned, idx)
            or _match_char_literal(cleaned, idx)
        )
        if end is not None:
            idx = end
            continue
        if cleaned[idx] == "{":
            open_brace = idx
            break
        idx += 1
    if open_brace == -1:
        return ""

    depth = 0
    idx = open_brace
    while idx < n:
        end = (
            _match_raw_string(cleaned, idx)
            or _match_string_literal(cleaned, idx)
            or _match_char_literal(cleaned, idx)
        )
        if end is not None:
            idx = end
            continue
        ch = cleaned[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return cleaned[open_brace + 1 : idx]
        idx += 1
    return ""


def parse_builtin_codes(sarif_source: str) -> list[str]:
    """Extract built-in KEEN### rule codes from `src/sarif.rs::rule_description`."""
    body = extract_fn_body(sarif_source, "rule_description")
    return list(dict.fromkeys(CODE_RE.findall(body)))


def parse_canonical_anchors(sarif_source: str) -> dict[str, str]:
    """Extract canonical rule-doc anchors from `src/sarif.rs::rule_doc_anchor`."""
    body = extract_fn_body(sarif_source, "rule_doc_anchor")
    anchors: dict[str, str] = {}
    for lhs, anchor in ANCHOR_ARM_RE.findall(body):
        for code in ARM_CODE_RE.findall(lhs):
            anchors[code] = anchor
    return anchors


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
    codes = parse_builtin_codes(sarif)
    if not codes:
        print(f"no built-in KEEN rule codes found in {SARIF}", file=sys.stderr)
        return 1

    canonical_anchors = parse_canonical_anchors(sarif)
    if not canonical_anchors:
        print(f"no canonical rule anchors found in {SARIF}", file=sys.stderr)
        return 1

    expected_codes = [*codes, "KEEN_PLUGIN"]
    unmapped = [code for code in expected_codes if code not in canonical_anchors]
    if unmapped:
        print(
            "src/sarif.rs::rule_doc_anchor is missing canonical anchors for: "
            + ", ".join(unmapped),
            file=sys.stderr,
        )
        return 1

    missing = [code for code in expected_codes if re.search(rf"\b{code}\b", rules) is None]
    if missing:
        print(
            "website/rules.md is missing built-in rule codes: " + ", ".join(missing),
            file=sys.stderr,
        )
        return 1

    anchors = extract_anchors(rules)
    broken = [
        f"{code} (#{anchor})"
        for code, anchor in canonical_anchors.items()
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
        f"{len(canonical_anchors)} verified URL anchors: {', '.join(codes)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
