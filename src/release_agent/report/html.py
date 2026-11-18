"""Self-contained HTML report (no external assets), styled like the proposal's report card."""

from __future__ import annotations

from html import escape

from ..models import ADAPTER_LABELS, CheckResult, Finding, Report, Severity

_CSS = """
:root{--bg:#f6f8fa;--card:#fff;--fg:#0b1720;--muted:#5b6b78;--line:#dfe5ea;
--high:#e5484d;--med:#f5a524;--low:#3e8ed0;--ok:#1fb5a7;--info:#8a99a6}
@media (prefers-color-scheme:dark){:root{--bg:#0b1720;--card:#13263a;--fg:#e8eef3;--muted:#8fa3b3;--line:#22384d}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:1200px;margin:0 auto;padding:24px 16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:20px;margin-bottom:16px}
h1{font-size:22px;margin:0 0 4px}.sub{color:var(--muted);font-size:13px}
.badges{display:flex;gap:8px;flex-wrap:wrap;margin:12px 0}
.badge{border-radius:999px;padding:4px 14px;font-weight:700;font-size:13px;color:#0b1720}
.HIGH{background:var(--high)}.MEDIUM{background:var(--med)}.LOW{background:var(--low)}
.OK{background:var(--ok)}.INFO{background:var(--info)}
.wrap{overflow-x:auto}table{width:100%;border-collapse:collapse}
th{text-align:left;font-size:12px;letter-spacing:.08em;color:var(--muted);padding:8px;border-bottom:1px solid var(--line)}
td{padding:10px 8px;border-bottom:1px solid var(--line);vertical-align:top}
td .loc{color:var(--muted);font-size:12px;font-family:ui-monospace,Menlo,monospace}
.pill{display:inline-block;min-width:76px;text-align:center}
.gate{font-weight:700}.none{color:var(--muted)}
details{margin-top:6px}summary{cursor:pointer;color:var(--muted);font-size:13px}
ul{margin:6px 0 0 18px;padding:0}
"""


def render_html(report: Report) -> str:
    """Render the report as a standalone HTML page.

    Shows severity badges, the gate verdict, a findings table, and waived findings and notes.
    """
    c = report.counts()
    g = report.gate
    if g.blocked:
        gate = f"Blocked: findings at or above {g.fail_on.name}"
    elif g.threshold_reached:
        gate = f"Warning: findings at or above {g.fail_on.name} (not blocking)"
    else:
        gate = f"Ready: nothing at or above {g.fail_on.name}"

    rows = []
    for row in report.sorted_rows():
        if isinstance(row, Finding):
            sev = row.severity.name
            finding = escape(row.title)
            if row.subject and row.subject not in row.title:
                finding += f" <code>{escape(row.subject)}</code>"
            if row.environment:
                finding += f" <em>({escape(row.environment)})</em>"
            if row.location():
                finding += f'<div class="loc">{escape(row.location())}</div>'
            if row.detail:
                finding += f"<details><summary>details</summary>{escape(row.detail)}</details>"
            action = escape(row.action) if row.action else '<span class="none">-</span>'
            check = escape(row.display_check)
        else:
            assert isinstance(row, CheckResult)
            sev = "OK"
            finding = escape(row.summary or "No issues found")
            action = '<span class="none">None</span>'
            check = escape(ADAPTER_LABELS.get(row.adapter or "", row.title))
        rows.append(
            f'<tr><td><span class="badge pill {sev}">{sev}</span></td><td><b>{check}</b></td>'
            f"<td>{finding}</td><td>{action}</td></tr>"
        )

    extras = []
    waived = [f for f in report.findings if f.waived]
    if waived:
        items = "".join(
            f"<li>[{f.severity.name}] {escape(f.display_check)}: {escape(f.title)} - "
            f"{escape(f.waiver_reason or '')}</li>" for f in waived
        )
        extras.append(f'<div class="card"><b>Waived findings</b><ul>{items}</ul></div>')
    notes = list(dict.fromkeys(list(report.notes) + [n for r in report.results for n in r.notes]))
    errs = [f"<li>{escape(r.title)} could not complete: <code>{escape(r.error or '')}</code></li>"
            for r in report.results if r.error]
    if notes or errs:
        items = "".join(errs) + "".join(f"<li>{escape(n)}</li>" for n in notes)
        extras.append(f'<div class="card"><b>Notes</b><ul>{items}</ul></div>')

    badge = lambda s, n: f'<span class="badge {s}">{n} {s}</span>'  # noqa: E731
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Release readiness: {escape(report.project)}</title><style>{_CSS}</style></head>
<body><main>
<div class="card">
<h1>Release readiness report: {escape(report.project)}</h1>
<div class="sub">{escape(report.base or 'no baseline')} &rarr; {escape(report.head or 'working tree')} ·
{report.changed_files} changed files · environments: {escape(', '.join(report.environments) or '-')} ·
generated {escape(report.generated_at)}</div>
<div class="badges">{badge('HIGH', c['HIGH'])}{badge('MEDIUM', c['MEDIUM'])}{badge('LOW', c['LOW'])}{badge('OK', c['OK'])}</div>
<div class="gate">{escape(gate)}</div>
</div>
<div class="card wrap"><table>
<thead><tr><th>SEVERITY</th><th>CHECK</th><th>FINDING</th><th>ACTION BEFORE DEPLOY</th></tr></thead>
<tbody>{''.join(rows) or '<tr><td colspan="4">No checks ran.</td></tr>'}</tbody></table></div>
{''.join(extras)}
<div class="sub">Release Readiness Agent v{escape(report.agent_version)} · severity order {' &gt; '.join(s.name for s in sorted(Severity, reverse=True))}</div>
</main></body></html>
"""
