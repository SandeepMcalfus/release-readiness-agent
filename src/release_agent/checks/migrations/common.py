"""Helpers shared by migration adapters: turning risks into findings, low-traffic matching."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import replace

from ...models import Finding, Severity
from ...util.text import compile_patterns, first_match
from .sql import SqlRisk, normalize_table

RULE_TITLES = {
    "destructive": "Destructive change",
    "rename": "Breaking rename",
    "not-null-without-default": "NOT NULL column without default",
    "schema-change": "Schema change needs review",
    "locking-ddl": "Locking DDL",
    "opaque-change": "Opaque change",
    "unique-on-existing-data": "Unique index/constraint on existing data",
}

# Risks whose cost grows with the number of rows. On a table listed in rules.large_tables
# they are raised to HIGH; `scans` marks the schema changes that rewrite or scan the table.
_SIZE_SENSITIVE_RULES = ("locking-ddl", "unique-on-existing-data")


def large_table_match(ctx, table: str | None) -> str | None:  # noqa: ANN001
    """The rules.large_tables entry that matches `table` ("orders", "public.orders", /regex/)."""
    t = normalize_table(table)
    if not t:
        return None
    candidates = (t, t.rsplit(".", 1)[-1])
    for raw in ctx.project.large_table_patterns:
        if len(raw) >= 2 and raw.startswith("/") and raw.endswith("/"):
            rx = re.compile(raw[1:-1], re.IGNORECASE)
            if any(rx.fullmatch(c) for c in candidates):
                return raw
        else:
            want = normalize_table(raw)
            if want and (want == t or ("." not in want and want == candidates[1])):
                return raw
    return None


def _escalate(ctx, r: SqlRisk) -> SqlRisk:  # noqa: ANN001
    """Raise a size-sensitive or table-scanning risk to HIGH when its table is a large table.

    Returns `r` unchanged if it is already HIGH, not size-sensitive, or the table isn't listed.
    """
    if r.severity >= Severity.HIGH or not (r.rule in _SIZE_SENSITIVE_RULES or r.scans):
        return r
    hit = large_table_match(ctx, r.table)
    if not hit:
        return r
    action = r.action
    if "low-traffic" not in action.lower():
        action += "; large table: schedule a low-traffic window"
    return replace(
        r,
        severity=Severity.HIGH,
        message=f"{r.message} (large table)",
        action=action,
        op=f"{r.op} [large table: rules.large_tables {hit!r}]",
    )


def risks_to_findings(
    ctx,
    risks: list[SqlRisk],
    *,
    unit: str,
    file: str | None,
    line: int | None,  # noqa: ANN001
    new_tables: set[str] | None = None,
) -> list[Finding]:
    """One finding per (unit, rule); the most severe risk leads, the rest go in detail.

    new_tables: tables created by this release. A unique index on them cannot meet old
    duplicates and they are not large yet, so size/data risks on them are dropped/kept as is.
    """
    created = {t for t in (normalize_table(x) for x in (new_tables or ())) if t}
    groups: dict[str, list[SqlRisk]] = defaultdict(list)
    for r in risks:
        if r.table and (r.table in created or r.table.rsplit(".", 1)[-1] in created):
            if r.rule == "unique-on-existing-data":
                continue
        else:
            r = _escalate(ctx, r)
        groups[r.rule].append(r)
    out: list[Finding] = []
    for rule, items in groups.items():
        items.sort(key=lambda r: -int(r.severity))
        lead = items[0]
        title = f"{lead.message}"
        if len(items) > 1:
            title += f" (+{len(items) - 1} more)"
        detail_lines = [f"{unit}: {RULE_TITLES.get(rule, rule)}"]
        for r in items:
            detail_lines.append(f"- {r.op}" + (f": {r.statement}" if r.statement else ""))
        out.append(
            ctx.finding(
                rule,
                lead.severity,
                title,
                action=lead.action,
                detail="\n".join(detail_lines),
                file=file,
                line=lead.line or line,
                subject=unit,
                operations=[r.op for r in items],
                tables=sorted({r.table for r in items if r.table}),
            )
        )
    return out


def low_traffic_patterns(ctx) -> list[re.Pattern]:  # noqa: ANN001
    """Compiled regexes for the project's rules.low_traffic patterns."""
    return compile_patterns(ctx.project.low_traffic_patterns)


def pattern_word(pattern: str) -> str:
    """Human label for a compiled user pattern (plain words were re.escape'd)."""
    plain = re.sub(r"\\(.)", r"\1", pattern)
    return plain if re.fullmatch(r"[\w .-]+", plain) else "low-traffic"


def low_traffic_finding(
    ctx,  # noqa: ANN001
    patterns: list[re.Pattern],
    *,
    unit: str,
    kind: str,
    values: list[str | None],
    file: str | None,
    line: int | None,
) -> Finding | None:
    """HIGH "low-traffic" finding if any of `values` matches a low-traffic pattern, else None.

    `kind` names what was matched (e.g. changeset, migration) and goes into the title.
    """
    hit = first_match(patterns, *values)
    if not hit:
        return None
    word = pattern_word(hit)
    title = (
        f"{unit} {kind} detected"
        if word.lower() in unit.lower()
        else f"{unit} {word} {kind} detected"
    )
    return ctx.finding(
        "low-traffic",
        Severity.HIGH,
        title,
        action="Schedule a low-traffic window",
        detail=f"Matches the project's low_traffic rule {word!r} (rules.low_traffic).",
        file=file,
        line=line,
        subject=unit,
        pattern=word,
    )
