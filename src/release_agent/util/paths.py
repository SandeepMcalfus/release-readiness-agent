"""Glob matching with `**` support (repo-relative, POSIX separators)."""

from __future__ import annotations

import functools
import re
from collections.abc import Iterable


def normalize(path: str) -> str:
    """Repo-relative POSIX form: backslashes to slashes, leading `./` and `/` removed."""
    p = path.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p.lstrip("/")


def _split_alternatives(body: str) -> list[str]:
    """Split `a,b{c,d},e` on top-level commas only."""
    parts, depth, cur = [], 0, []
    for ch in body:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts


def _matching_brace(pat: str, i: int) -> int:
    """Index of the `}` closing the `{` at `i`, honouring nesting; -1 if unbalanced."""
    depth = 0
    for j in range(i, len(pat)):
        if pat[j] == "{":
            depth += 1
        elif pat[j] == "}":
            depth -= 1
            if depth == 0:
                return j
    return -1


def _translate(pat: str) -> str:
    """Translate a glob into an (unanchored) regex fragment.

    Supports `*`, `**`, `?`, `[...]` / `[!...]` classes and nested `{a,b}` alternatives.
    """
    i, n = 0, len(pat)
    out = []
    while i < n:
        c = pat[i]
        if c == "*":
            if i + 1 < n and pat[i + 1] == "*":
                # '**' : any number of path segments
                i += 2
                if i < n and pat[i] == "/":
                    i += 1
                    out.append("(?:.*/)?")
                else:
                    out.append(".*")
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[":
            j = pat.find("]", i + 1)
            if j == -1:
                out.append(re.escape(c))
            else:
                body = pat[i + 1 : j]
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append(f"[{body}]")
                i = j
        elif c == "{":
            j = _matching_brace(pat, i)
            if j == -1:
                out.append(re.escape(c))
            else:
                # alternatives may themselves contain wildcards / nested braces
                alts = _split_alternatives(pat[i + 1 : j])
                out.append("(?:" + "|".join(_translate(a) for a in alts) + ")")
                i = j
        else:
            out.append(re.escape(c))
        i += 1
    return "".join(out)


@functools.lru_cache(maxsize=2048)
def _compile(pattern: str) -> re.Pattern[str]:
    """Anchored regex for a glob (cached); a slash-free pattern matches at any depth."""
    pat = normalize(pattern)
    # A pattern with no slash matches the basename anywhere (gitignore-like convenience).
    if "/" not in pat:
        pat = "**/" + pat
    return re.compile("^" + _translate(pat) + "$")


def glob_match(pattern: str, path: str) -> bool:
    """True if the normalized `path` matches the glob `pattern`."""
    return bool(_compile(pattern).match(normalize(path)))


@functools.lru_cache(maxsize=512)
def _compile_any(patterns: tuple[str, ...]) -> re.Pattern[str] | None:
    """One regex matching any of the patterns (None for an empty list)."""
    if not patterns:
        return None
    return re.compile("|".join(f"(?:{_compile(p).pattern})" for p in patterns))


def match_any(patterns: Iterable[str], path: str) -> bool:
    """True if `path` matches at least one of the globs (False for no patterns)."""
    rx = _compile_any(tuple(patterns))
    return bool(rx and rx.match(normalize(path)))


def filter_paths(
    paths: Iterable[str], include: Iterable[str], exclude: Iterable[str] = ()
) -> list[str]:
    """Normalized paths that match an include glob (any, if none given) and no exclude glob."""
    inc = _compile_any(tuple(include))
    exc = _compile_any(tuple(exclude))
    out = []
    for p in paths:
        np = normalize(p)
        if inc is not None and not inc.match(np):
            continue
        if exc is not None and exc.match(np):
            continue
        out.append(np)
    return out
