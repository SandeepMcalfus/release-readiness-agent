"""Markdown report: used for PR/MR comments and change-mode PR bodies."""

from __future__ import annotations

from ..models import CheckResult, Finding, Report, Severity

COMMENT_MARKER = "<!-- release-readiness-agent:report -->"

_BADGE = {
    "HIGH": "🔴 HIGH",
    "MEDIUM": "🟠 MEDIUM",
    "LOW": "🔵 LOW",
    "INFO": "⚪ INFO",
    "OK": "🟢 OK",
}


def _esc(s: str | None) -> str:
    """Plain text for a markdown table cell / line. HTML-escaped: GitHub would otherwise
    swallow tag-like words such as `<rollback>` or `List<String>`."""
    if not s:
        return ""
    return (
        s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("|", "\\|")
        .replace("\r", "")
        .replace("\n", "<br>")
    )


def _code(s: str | None) -> str:
    """Text inside a `code span`: shown literally by markdown, so no HTML entities."""
    if not s:
        return ""
    return s.replace("`", "'").replace("|", "\\|").replace("\r", "").replace("\n", " ")


def render_markdown(report: Report, *, marker: bool = True, include_info: bool = False,
                    max_rows: int = 200) -> str:
    """Render the report as markdown for a PR/MR comment or step summary.

    Starts with COMMENT_MARKER (so the comment can be updated) unless marker is False.
    INFO rows are hidden unless include_info; rows beyond max_rows are counted, not shown.
    """
    c = report.counts()
    out: list[str] = []
    if marker:
        out.append(COMMENT_MARKER)
    g = report.gate
    if g.blocked:
        verdict = f"⛔ **Blocked**: findings at or above {g.fail_on.name}"
    elif g.threshold_reached:
        verdict = f"⚠️ **Warning**: findings at or above {g.fail_on.name} (not blocking, mode=warn)"
    else:
        verdict = "✅ **Ready**: nothing at or above " + g.fail_on.name
    out.append(f"## Release readiness report: `{_code(report.project)}`")
    out.append("")
    out.append(
        f"**{c['HIGH']} HIGH** · **{c['MEDIUM']} MEDIUM** · {c['LOW']} LOW · **{c['OK']} OK**"
        + (f" · {c['WAIVED']} waived" if c["WAIVED"] else "")
        + f"  \n{verdict}"
    )
    out.append("")
    out.append(
        f"<sub>Range `{_code(report.base or 'no baseline')}` → `{_code(report.head or 'working tree')}` · "
        f"{report.changed_files} changed files · environments: {_esc(', '.join(report.environments) or '-')}</sub>"
    )
    out.append("")
    out.append("| Severity | Check | Finding | Action before deploy |")
    out.append("|---|---|---|---|")
    n = 0
    hidden = 0
    for row in report.sorted_rows():
        if isinstance(row, Finding):
            if row.severity == Severity.INFO and not include_info:
                continue
            if n >= max_rows:
                hidden += 1
                continue
            finding = _esc(row.title)
            if row.subject and row.subject not in row.title:
                finding += f" `{_code(row.subject)}`"
            if row.environment:
                finding += f" _({_esc(row.environment)})_"
            if row.location():
                finding += f"<br><sub>{_esc(row.location())}</sub>"
            out.append(f"| {_BADGE[row.severity.name]} | {_esc(row.display_check)} | {finding} | "
                       f"{_esc(row.action) or '-'} |")
        else:
            assert isinstance(row, CheckResult)
            from ..models import ADAPTER_LABELS

            label = ADAPTER_LABELS.get(row.adapter or "", row.title)
            out.append(f"| {_BADGE['OK']} | {_esc(label)} | {_esc(row.summary or 'No issues found')} | None |")
        n += 1
    if hidden:
        out.append(f"| | | _{hidden} more findings omitted; see the JSON/HTML report_ | |")

    details = [f for f in report.active_findings if f.detail and f.severity >= Severity.LOW]
    if details:
        out.append("")
        out.append("<details><summary>Details</summary>")
        out.append("")
        for f in details[:max_rows]:
            loc = f" ({_esc(f.location())})" if f.location() else ""
            out.append(f"- **{_esc(f.title)}**{loc} · `{f.rule}`: {_esc(f.detail)}")
        out.append("")
        out.append("</details>")

    waived = [f for f in report.findings if f.waived]
    if waived:
        out.append("")
        out.append("<details><summary>Waived findings</summary>")
        out.append("")
        for f in waived:
            out.append(f"- [{f.severity.name}] {_esc(f.display_check)}: {_esc(f.title)}"
                       f"{' `' + _code(f.subject) + '`' if f.subject else ''}: {_esc(f.waiver_reason)}")
        out.append("")
        out.append("</details>")

    errors = [r for r in report.results if r.error]
    notes = list(dict.fromkeys(list(report.notes) + [x for r in report.results for x in r.notes]))
    if errors or notes:
        out.append("")
        out.append("<details><summary>Notes</summary>")
        out.append("")
        for r in errors:
            out.append(f"- ❗ {_esc(r.title)} could not complete: `{_code(r.error)}`")
        for x in notes:
            out.append(f"- {_esc(x)}")
        out.append("")
        out.append("</details>")
    out.append("")
    out.append(f"<sub>Release Readiness Agent v{_esc(report.agent_version)} · {report.generated_at}</sub>")
    return "\n".join(out) + "\n"
