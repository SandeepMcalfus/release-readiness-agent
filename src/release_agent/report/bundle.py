"""Renderers for a bundle (prod deploy) report: one section per service whose hash moved."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from ..models import Severity
from .markdown import _BADGE, _code, _esc, render_markdown
from .text import render_text

if TYPE_CHECKING:
    from ..bundle import BundleReport, ServiceResult

BUNDLE_COMMENT_MARKER = "<!-- release-readiness-agent:bundle -->"

_DIRECTION = {
    "upgrade": "⬆️ upgrade",
    "rollback": "⏪ rollback",
    "diverged": "🔀 diverged",
    "added": "🆕 new service",
    "removed": "🗑️ removed",
}


def _short(sha: str | None) -> str:
    """First 12 chars of a hash, or '-' when there is none."""
    return sha[:12] if sha else "-"


def _status(sr: ServiceResult) -> str:
    """One-word outcome for a service row."""
    if sr.skipped:
        return "skipped"
    if sr.error:
        return "❗ not checked"
    worst = sr.max_severity()
    return _BADGE.get(worst.name, _BADGE["OK"]) if worst > Severity.INFO else _BADGE["OK"]


def _verdict(report: BundleReport) -> str:
    """Overall gate line."""
    g = report.gate
    if g.blocked:
        return f"⛔ **Blocked**: {', '.join(g.reasons)}"
    if g.threshold_reached:
        return f"⚠️ **Warning** (mode=warn): {', '.join(g.reasons)}"
    return f"✅ **Ready to deploy**: nothing at or above {g.fail_on.name}"


# --------------------------------------------------------------------------- markdown


def render_bundle_markdown(
    report: BundleReport, *, marker: bool = True, include_info: bool = False
) -> str:
    """Markdown for the prod deploy PR comment: summary table, then a section per service."""
    c = report.counts()
    out: list[str] = [BUNDLE_COMMENT_MARKER] if marker else []
    out.append(f"## Production release check: `{_code(report.project)}`")
    out.append("")
    out.append(
        f"**{len(report.services)} service(s) changed** · **{c['HIGH']} HIGH** · "
        f"**{c['MEDIUM']} MEDIUM** · {c['LOW']} LOW  \n{_verdict(report)}"
    )
    out.append("")
    out.append(
        f"<sub>Deploy repo range `{_code(report.base or 'no baseline')}` → "
        f"`{_code(report.head or 'working tree')}`</sub>"
    )
    out.append("")
    if report.services:
        out.append("| Service | Change | Previous → New | Commits | Result |")
        out.append("|---|---|---|---|---|")
        for sr in report.services:
            b = sr.bump
            ns = f"<br><sub>{_esc(b.namespace)}</sub>" if b.namespace else ""
            out.append(
                f"| **{_esc(sr.service)}**{ns} | {_DIRECTION.get(sr.direction, sr.direction)} | "
                f"`{_short(b.old)}` → `{_short(b.new)}` | {sr.commits_total} | {_status(sr)} |"
            )
        out.append("")

    for sr in report.services:
        out.extend(_service_section(sr, include_info))

    if report.notes:
        out.append("<details><summary>Notes</summary>")
        out.append("")
        out.extend(f"- {_esc(n)}" for n in report.notes)
        out.append("")
        out.append("</details>")
    return "\n".join(out) + "\n"


def _service_section(sr: ServiceResult, include_info: bool) -> list[str]:
    """Collapsible markdown section for one service."""
    b = sr.bump
    open_attr = " open" if sr.max_severity() >= Severity.MEDIUM or sr.error else ""
    out = [
        f"<details{open_attr}><summary><b>{_esc(sr.service)}</b> · "
        f"{_DIRECTION.get(sr.direction, sr.direction)} · {_status(sr)}</summary>",
        "",
    ]
    out.append(f"File `{_code(b.file)}` · repo `{_code(sr.repo or '-')}`  ")
    out.append(f"`{b.old or '-'}` → `{b.new or '-'}`")
    out.append("")
    bundle_findings = [f for f in sr.findings if include_info or f.severity > Severity.INFO]
    if bundle_findings:
        out.append("| Severity | Finding | Action before deploy |")
        out.append("|---|---|---|")
        for f in sorted(bundle_findings, key=lambda f: -int(f.severity)):
            detail = f"<br><sub>{_esc(f.detail)}</sub>" if f.detail else ""
            out.append(
                f"| {_BADGE[f.severity.name]} | {_esc(f.title)}{detail} | {_esc(f.action) or '-'} |"
            )
        out.append("")
    if b.config_changes:
        out.append("**Deploy config changed alongside the version:**")
        out.append("")
        for key, old, new in b.config_changes:
            out.append(f"- `{_code(key)}`: `{_code(str(old))}` → `{_code(str(new))}`")
        out.append("")
    if sr.commits:
        more = f" (showing {len(sr.commits)})" if sr.commits_total > len(sr.commits) else ""
        out.append(f"**Commits going to prod: {sr.commits_total}{more}**")
        out.append("")
        for cm in sr.commits:
            out.append(
                f"- `{cm.sha[:8]}` {_esc(cm.subject)} <sub>{_esc(cm.author)}, {cm.date}</sub>"
            )
        out.append("")
    if sr.dropped:
        out.append(f"**Commits currently in prod that this release removes: {len(sr.dropped)}**")
        out.append("")
        for cm in sr.dropped:
            out.append(
                f"- `{cm.sha[:8]}` {_esc(cm.subject)} <sub>{_esc(cm.author)}, {cm.date}</sub>"
            )
        out.append("")
    if sr.report:
        body = render_markdown(sr.report, marker=False, include_info=include_info)
        # drop the per-repo heading; the section summary already names the service
        lines = [ln for ln in body.splitlines() if not ln.startswith("## Release readiness report")]
        out.extend(lines)
        out.append("")
    out.append("</details>")
    out.append("")
    return out


# --------------------------------------------------------------------------- text


def render_bundle_text(report: BundleReport, *, color: bool = False, verbose: bool = False) -> str:
    """Terminal output: summary table, then each service's commits and readiness report."""
    c = report.counts()
    out = [
        f"PRODUCTION RELEASE CHECK: {report.project}",
        f"Deploy repo range: {report.base or 'no baseline'} -> {report.head or 'working tree'}",
        f"{len(report.services)} service(s) changed | {c['HIGH']} HIGH | "
        f"{c['MEDIUM']} MEDIUM | {c['LOW']} LOW",
        _verdict(report).replace("**", ""),
        "",
    ]
    if report.services:
        w = max(len(sr.service) for sr in report.services)
        out.append(
            f"{'SERVICE'.ljust(w)}  {'CHANGE':<10}  "
            f"{'PREVIOUS':<12} -> {'NEW':<12}  COMMITS  RESULT"
        )
        for sr in report.services:
            res = "skipped" if sr.skipped else "NOT CHECKED" if sr.error else sr.max_severity().name
            out.append(
                f"{sr.service.ljust(w)}  {sr.direction:<10}  {_short(sr.bump.old):<12} -> "
                f"{_short(sr.bump.new):<12}  {sr.commits_total:>7}  {res}"
            )
        out.append("")
    for sr in report.services:
        out.append("=" * 78)
        out.append(f"{sr.service}  [{sr.direction}]  {sr.bump.old or '-'} -> {sr.bump.new or '-'}")
        out.append(f"file: {sr.bump.file}   repo: {sr.repo or '-'}")
        for f in sorted(sr.findings, key=lambda f: -int(f.severity)):
            if f.severity > Severity.INFO or verbose:
                out.append(f"  [{f.severity.name}] {f.title}")
                if f.action:
                    out.append(f"         -> {f.action}")
                if f.detail:
                    out.append(f"         {f.detail}")
        for key, old, new in sr.bump.config_changes:
            out.append(f"  config {key}: {old} -> {new}")
        if sr.commits:
            out.append(f"  commits ({sr.commits_total}):")
            out.extend(f"    {cm.sha[:8]} {cm.date} {cm.author}: {cm.subject}" for cm in sr.commits)
        if sr.dropped:
            out.append(f"  removed from prod ({len(sr.dropped)}):")
            out.extend(f"    {cm.sha[:8]} {cm.date} {cm.author}: {cm.subject}" for cm in sr.dropped)
        if sr.report:
            out.append("")
            out.append(render_text(sr.report, color=color, verbose=verbose).rstrip())
        out.append("")
    for n in report.notes:
        out.append(f"note: {n}")
    return "\n".join(out).rstrip() + "\n"


# --------------------------------------------------------------------------- json


def render_bundle_json(report: BundleReport) -> str:
    """Machine-readable bundle report."""

    def svc(sr: ServiceResult) -> dict:
        """JSON for one service."""
        return {
            "service": sr.service,
            "file": sr.bump.file,
            "namespace": sr.bump.namespace,
            "repo": sr.repo,
            "old": sr.bump.old,
            "new": sr.bump.new,
            "direction": sr.direction,
            "max_severity": sr.max_severity().name,
            "error": sr.error,
            "skipped": sr.skipped,
            "config_changes": [
                {"key": k, "old": o, "new": n} for k, o, n in sr.bump.config_changes
            ],
            "commits_total": sr.commits_total,
            "commits": [vars(c) for c in sr.commits],
            "dropped_commits": [vars(c) for c in sr.dropped],
            "findings": [f.to_dict() for f in sr.findings],
            "report": sr.report.to_dict() if sr.report else None,
        }

    data = {
        "project": report.project,
        "base": report.base,
        "head": report.head,
        "counts": report.counts(),
        "gate": report.gate.to_dict(),
        "notes": report.notes,
        "services": [svc(sr) for sr in report.services],
    }
    return json.dumps(data, indent=2, default=str) + "\n"


BUNDLE_FORMATS = {
    "text": render_bundle_text,
    "markdown": render_bundle_markdown,
    "md": render_bundle_markdown,
    "json": render_bundle_json,
}


def render_bundle(report: BundleReport, fmt: str = "text", **kw) -> str:
    """Render a bundle report as text, markdown or json."""
    try:
        fn = BUNDLE_FORMATS[fmt.lower()]
    except KeyError as exc:
        raise ValueError(
            f"unknown bundle report format {fmt!r}; choose from text, markdown, json"
        ) from exc
    return fn(report, **kw)
