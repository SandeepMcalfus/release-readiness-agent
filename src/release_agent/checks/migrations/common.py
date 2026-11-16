"""Helpers shared by migration adapters: turning risks into findings, low-traffic matching."""

from __future__ import annotations

import re
from collections import defaultdict

from ...models import Finding, Severity
from ...util.text import compile_patterns, first_match
from .sql import SqlRisk

RULE_TITLES = {
    "destructive": "Destructive change",
    "rename": "Breaking rename",
    "not-null-without-default": "NOT NULL column without default",
    "schema-change": "Schema change needs review",
    "locking-ddl": "Locking DDL",
    "opaque-change": "Opaque change",
}


def risks_to_findings(
    ctx,
    risks: list[SqlRisk],
    *,
    unit: str,
    file: str | None,
    line: int | None,  # noqa: ANN001
) -> list[Finding]:
    """One finding per (unit, rule); the most severe risk leads, the rest go in detail."""
    groups: dict[str, list[SqlRisk]] = defaultdict(list)
    for r in risks:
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
            )
        )
    return out


def low_traffic_patterns(ctx) -> list[re.Pattern]:  # noqa: ANN001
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
