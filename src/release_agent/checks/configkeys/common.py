"""Helpers shared by the config-key adapters (and reused by the messaging check)."""

from __future__ import annotations

import fnmatch
import posixpath
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any

from ...models import Finding, Severity
from ...util.paths import glob_match
from ...util.yamlutil import load_documents

# Values that mean "somebody must still fill this in". Plain strings match exactly
# (case-insensitive); /.../ entries are regular expressions.
PLACEHOLDERS = [
    "",
    "CHANGE_ME",
    "CHANGEME",
    "TODO",
    "TBD",
    "FIXME",
    "REPLACE_ME",
    "REPLACEME",
    "/^<[^<>]*>$/",
]
PLACEHOLDERS_WITH_ENV_REF = [*PLACEHOLDERS, r"/^\$\{[^}:]*\}$/"]

TEST_EXCLUDES = [
    "**/src/test/**",
    "**/test/**",
    "**/tests/**",
    "**/__tests__/**",
    "**/*_test.go",
    "**/*.test.*",
    "**/*.spec.*",
    "**/test_*.py",
    "**/*_test.py",
]


class PlaceholderMatcher:
    """Callable that tells whether a config value is a "fill me in" placeholder."""

    def __init__(self, patterns: Iterable[str], null_is_placeholder: bool = True):
        """Split patterns into exact (case-insensitive) strings and /regex/ entries."""
        self.null = null_is_placeholder
        self.exact: set[str] = set()
        self.regexes: list[re.Pattern[str]] = []
        for p in patterns:
            p = str(p)
            if len(p) >= 2 and p.startswith("/") and p.endswith("/"):
                self.regexes.append(re.compile(p[1:-1], re.IGNORECASE))
            else:
                self.exact.add(p.strip().lower())

    def __call__(self, value: Any) -> bool:
        """True if value is a placeholder; None counts only when null_is_placeholder is set.

        Non-string values are never placeholders; strings are stripped before matching.
        """
        if value is None:
            return self.null
        if not isinstance(value, str):
            return False
        v = value.strip()
        if v.lower() in self.exact:
            return True
        return any(r.search(v) for r in self.regexes)


def key_ignored(key: str, patterns: Iterable[str]) -> bool:
    """True if the key matches any of the ignore globs (case-insensitive)."""
    k = key.lower()
    return any(fnmatch.fnmatchcase(k, p.lower()) for p in patterns)


# --------------------------------------------------------------------------- issues


@dataclass
class Issue:
    """A finding before per-environment aggregation. `{envs}` in title/detail/action is
    replaced with the list of affected environments."""

    rule: str
    severity: Severity | str
    title: str
    action: str = ""
    detail: str = ""
    file: str | None = None
    line: int | None = None
    subject: str | None = None
    env: str | None = None


def emit(ctx, issues: list[Issue]) -> list[Finding]:  # noqa: ANN001
    """Merge issues that differ only by environment into one finding."""
    order = [e.name for e in ctx.environments]
    groups: dict[tuple, list[Issue]] = {}
    for i in issues:
        key = (i.rule, str(i.severity), i.title, i.action, i.detail, i.file, i.line, i.subject)
        groups.setdefault(key, []).append(i)
    out: list[Finding] = []
    for items in groups.values():
        first = items[0]
        envs = []
        for i in items:
            if i.env and i.env not in envs:
                envs.append(i.env)
        envs.sort(key=lambda e: order.index(e) if e in order else len(order))
        env_text = ", ".join(envs) if envs else "all environments"

        def fill(s: str) -> str:
            """Substitute the affected environment list for `{envs}` in s."""
            return s.replace("{envs}", env_text)

        detail = fill(first.detail)
        if len(envs) > 1 and "{envs}" not in first.detail and "{envs}" not in first.title:
            detail = (detail + "\n" if detail else "") + f"Environments: {env_text}"
        out.append(
            ctx.finding(
                first.rule,
                first.severity,
                fill(first.title),
                action=fill(first.action),
                detail=detail,
                file=first.file,
                line=first.line,
                subject=first.subject,
                environment=envs[0] if len(envs) == 1 else None,
            )
        )
    return out


def no_environments(ctx) -> list[Finding]:  # noqa: ANN001
    """Mark the check unverified and return a `no-environments` finding.

    Used by every adapter when no target environments are declared in release-agent.yaml.
    """
    ctx.unverified = True
    ctx.summary = "No target environments declared"
    return [
        ctx.finding(
            "no-environments",
            ctx.project.gating.unverified,
            "No target environments declared",
            action="Declare `environments:` (e.g. [dev, staging, prod]) in release-agent.yaml",
            detail="The config check compares configuration per target environment; "
            "without environments nothing can be verified.",
        )
    ]


# --------------------------------------------------------------------------- files


def match_rel(pattern: str, rel: str) -> bool:
    """Glob relative to a directory. A pattern without '/' matches only direct children."""
    if "/" in pattern:
        return glob_match(pattern, rel)
    return "/" not in rel and fnmatch.fnmatchcase(rel, pattern)


def files_for_env(
    files: Iterable[str], base_dir: str, patterns: Iterable[str], env
) -> list[str]:  # noqa: ANN001
    """Files matching env patterns relative to base_dir ('/x' = relative to repo root)."""
    files = list(files)
    out: list[str] = []
    for pat in patterns:
        p = env.expand(pat) if env is not None else pat.replace("{env}", "*")
        if p.startswith("/"):
            matches = [f for f in files if match_rel(p[1:], f)]
        else:
            prefix = f"{base_dir}/" if base_dir else ""
            matches = [f for f in files if f.startswith(prefix) and match_rel(p, f[len(prefix) :])]
        for m in matches:
            if m not in out:
                out.append(m)
    return out


_TOKEN_SPLIT = re.compile(r"[/._\-]")


def belongs_to_other_env(path: str, env: str, all_envs: Iterable[str]) -> bool:
    """True if the path is clearly scoped to a *different* environment (e.g. deploy/dev/...)."""
    tokens = set(_TOKEN_SPLIT.split(path.lower()))
    if env.lower() in tokens:
        return False
    return any(n.lower() in tokens for n in all_envs if n and n != env)


def dirname(path: str) -> str:
    """Directory part of a repo path, with "" (not ".") for the repo root."""
    d = posixpath.dirname(path)
    return "" if d == "." else d


def changed_paths(ctx) -> set[str]:  # noqa: ANN001
    """All paths touched between base and head, including the old path of renames."""
    out: set[str] = set()
    for c in ctx.workspace.changes.files:
        out.add(c.path)
        if c.old_path:
            out.add(c.old_path)
    return out


# --------------------------------------------------------------------------- YAML


def load_yaml_mapping(text: str | None) -> dict:
    """Load YAML text into one mapping (multiple documents are merged). Raises ValueError."""
    from ...util.yamlutil import deep_merge

    if text is None or not text.strip():
        return {}
    try:
        docs = load_documents(text)
    except Exception as exc:  # yaml.YAMLError and friends
        raise ValueError(str(exc).splitlines()[0] if str(exc) else type(exc).__name__) from exc
    for d in docs:
        if not isinstance(d, dict):
            raise ValueError(f"expected a mapping at top level, got {type(d).__name__}")
    if not docs:
        return {}
    out: dict = docs[0]
    for d in docs[1:]:
        out = deep_merge(out, d)
    return out


def yaml_key_line(text: str | None, dotted: str) -> int | None:
    """Best-effort line of a dotted key in a YAML document."""
    if not text:
        return None
    pos = 0
    line = None
    for seg in dotted.split("."):
        seg = re.sub(r"\[\d+\]$", "", seg)
        m = re.compile(rf"^[ \t\-]*[\"']?{re.escape(seg)}[\"']?[ \t]*:", re.M).search(text, pos)
        if not m:
            break
        pos = m.end()
        line = text.count("\n", 0, m.start()) + 1
    return line


def path_exists(data: Any, dotted: str) -> bool:
    """True if the dotted path resolves to a non-null value."""
    cur = data
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False
    return cur is not None


def present(key: str, flat: dict[str, Any]) -> bool:
    """True if a flattened mapping has the dotted key, a child of it, or one of its parents."""
    if key in flat:
        return True
    pref = key + "."
    if any(k.startswith(pref) for k in flat):
        return True
    return any(key.startswith(k + ".") for k in flat)


# --------------------------------------------------------------------------- ${...}


def iter_placeholders(s: str) -> Iterator[tuple[str, str | None, int, int]]:
    """Yield (key, default_or_None, start, end) for each top-level ${...} in s."""
    if not isinstance(s, str):
        return
    i = 0
    while True:
        i = s.find("${", i)
        if i < 0:
            return
        k, depth = i + 2, 1
        while k < len(s) and depth:
            if s.startswith("${", k):
                depth += 1
                k += 2
                continue
            if s[k] == "}":
                depth -= 1
            k += 1
        if depth:
            return
        inner = s[i + 2 : k - 1]
        d, split = 0, None
        idx = 0
        while idx < len(inner):
            if inner.startswith("${", idx):
                d += 1
                idx += 2
                continue
            ch = inner[idx]
            if ch == "}":
                d -= 1
            elif ch == ":" and d == 0:
                split = idx
                break
            idx += 1
        key = inner if split is None else inner[:split]
        default = None if split is None else inner[split + 1 :]
        yield key.strip(), default, i, k
        i = k


# --------------------------------------------------------------------------- env vars


_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ENV_CONTAINER_KEYS = {
    "env",
    "envvars",
    "environment",
    "extraenv",
    "envvariables",
    "envfrom_values",
}


def env_var_names_from_yaml(data: Any, out: set[str]) -> None:
    """Collect env var names declared in k8s manifests / helm values."""
    if isinstance(data, dict):
        kind = data.get("kind")
        if kind in ("ConfigMap", "Secret") and isinstance(
            data.get("data") or data.get("stringData"), dict
        ):
            for src in (data.get("data") or {}, data.get("stringData") or {}):
                if isinstance(src, dict):
                    out.update(str(k) for k in src if _ENV_NAME.match(str(k)))
        if (
            "name" in data
            and ("value" in data or "valueFrom" in data)
            and isinstance(data["name"], str)
        ):
            out.add(data["name"])
        for k, v in data.items():
            if str(k).replace("_", "").replace(
                "-", ""
            ).lower() in _ENV_CONTAINER_KEYS and isinstance(v, dict):
                out.update(str(x) for x in v if _ENV_NAME.match(str(x)))
            env_var_names_from_yaml(v, out)
    elif isinstance(data, list):
        for v in data:
            env_var_names_from_yaml(v, out)


def parse_dotenv(text: str | None) -> dict[str, tuple[str, int]]:
    """KEY -> (value, line). Handles export, quotes, inline comments, multi-line quotes."""
    out: dict[str, tuple[str, int]] = {}
    if not text:
        return out
    lines = text.splitlines()
    i = 0
    key_re = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.\-]*)\s*=\s*(.*)$")
    while i < len(lines):
        raw = lines[i]
        lineno = i + 1
        i += 1
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        m = key_re.match(raw)
        if not m:
            continue
        key, val = m.group(1), m.group(2)
        if val[:1] in ('"', "'"):
            q = val[0]
            body = val[1:]
            while q not in body.replace("\\" + q, "") and i < len(lines):
                body += "\n" + lines[i]
                i += 1
            end = body.rfind(q)
            val = body[:end] if end >= 0 else body
        else:
            val = re.split(r"\s+#", val, maxsplit=1)[0].strip()
        out[key] = (val, lineno)
    return out
