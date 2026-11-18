"""Small text helpers shared by checks."""

from __future__ import annotations

import re


def find_line(text: str | None, needle: str | None, *, start: int = 0) -> int | None:
    """1-based line of the first occurrence of needle (or None)."""
    if not text or not needle:
        return None
    idx = text.find(needle, start)
    if idx < 0:
        return None
    return text.count("\n", 0, idx) + 1


def line_of_offset(text: str, offset: int) -> int:
    """1-based line number of the character at `offset` in text."""
    return text.count("\n", 0, max(0, offset)) + 1


def decode_bytes(data: bytes) -> str | None:
    """Decode file content; returns None for binary content."""
    if b"\x00" in data[:8192]:
        return None
    for enc in ("utf-8-sig", "utf-8"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1")


def compile_patterns(patterns: list[str] | None, *, flags: int = re.IGNORECASE) -> list[re.Pattern]:
    """Compile user patterns. Plain words become case-insensitive substring matches;
    patterns wrapped in /.../ are treated as regular expressions."""
    out: list[re.Pattern] = []
    for p in patterns or []:
        p = str(p)
        if len(p) >= 2 and p.startswith("/") and p.endswith("/"):
            out.append(re.compile(p[1:-1], flags))
        else:
            out.append(re.compile(re.escape(p), flags))
    return out


def first_match(patterns: list[re.Pattern], *values: str | None) -> str | None:
    """Source of the first pattern found in any of the values, or None."""
    for pat in patterns:
        for v in values:
            if v and pat.search(v):
                return pat.pattern
    return None


def strip_sql_comments(sql: str) -> str:
    """SQL with `/* ... */` and `--` comments replaced by spaces."""
    sql = re.sub(r"/\*.*?\*/", " ", sql, flags=re.S)
    sql = re.sub(r"--[^\n]*", " ", sql)
    return sql


def truncate(s: str, n: int = 200) -> str:
    """Stripped string cut to at most `n` characters, ending in an ellipsis if shortened."""
    s = s.strip()
    return s if len(s) <= n else s[: n - 1] + "…"
