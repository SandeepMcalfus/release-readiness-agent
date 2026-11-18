"""Plain-terminal report (ANSI colour when writing to a TTY)."""

from __future__ import annotations

import shutil
import textwrap

from ..models import CheckResult, Finding, Report, Severity

_COLORS = {
    "HIGH": "\033[1;31m",
    "MEDIUM": "\033[1;33m",
    "LOW": "\033[36m",
    "INFO": "\033[2m",
    "OK": "\033[1;32m",
}
_RESET = "\033[0m"


def _c(text: str, sev: str, color: bool) -> str:
    """Wrap text in the ANSI colour for a severity when color is on."""
    return f"{_COLORS.get(sev, '')}{text}{_RESET}" if color else text


def render_text(report: Report, *, color: bool = False, verbose: bool = False, width: int | None = None) -> str:
    """Render the report as a plain-text table sized to the terminal width.

    INFO rows and finding details appear only when verbose; ends with the gate verdict.
    """
    width = width or min(shutil.get_terminal_size((120, 20)).columns, 160)
    c = report.counts()
    lines: list[str] = []
    title = f"Release readiness report: {report.project}"
    lines.append(title)
    lines.append("=" * len(title))
    rng = f"{report.base or '(no baseline)'} -> {report.head or 'working tree'}"
    lines.append(f"Range: {rng}   Changed files: {report.changed_files}   "
                 f"Environments: {', '.join(report.environments) or '-'}")
    badges = [
        _c(f"{c['HIGH']} HIGH", "HIGH", color),
        _c(f"{c['MEDIUM']} MEDIUM", "MEDIUM", color),
        _c(f"{c['LOW']} LOW", "LOW", color),
        _c(f"{c['OK']} OK", "OK", color),
    ]
    if c["WAIVED"]:
        badges.append(f"{c['WAIVED']} waived")
    lines.append("   ".join(badges))
    lines.append("")

    rows: list[tuple[str, str, str, str]] = []
    for row in report.sorted_rows():
        if isinstance(row, Finding):
            if row.severity == Severity.INFO and not verbose:
                continue
            finding = row.title
            if row.subject and row.subject not in finding:
                finding += f" [{row.subject}]"
            if row.environment:
                finding += f" ({row.environment})"
            if row.location():
                finding += f"  @ {row.location()}"
            rows.append((row.severity.name, row.display_check, finding, row.action or "-"))
        else:
            assert isinstance(row, CheckResult)
            label = _result_label(row)
            rows.append(("OK", label, row.summary or "No issues found", "None"))

    if not rows:
        lines.append("No checks ran.")
    else:
        sev_w, chk_w = 8, max(12, min(18, max(len(r[1]) for r in rows)))
        rest = max(40, width - sev_w - chk_w - 6)
        fnd_w = int(rest * 0.58)
        act_w = rest - fnd_w
        header = f"{'SEVERITY':<{sev_w}}  {'CHECK':<{chk_w}}  {'FINDING':<{fnd_w}}  ACTION BEFORE DEPLOY"
        lines.append(header)
        lines.append("-" * min(width, len(header) + act_w - 20))
        for sev, chk, fnd, act in rows:
            fw = textwrap.wrap(fnd, fnd_w) or [""]
            aw = textwrap.wrap(act, act_w) or [""]
            cw = textwrap.wrap(chk, chk_w) or [""]
            for i in range(max(len(fw), len(aw), len(cw))):
                s = _c(f"{sev:<{sev_w}}", sev, color) if i == 0 else " " * sev_w
                lines.append(
                    f"{s}  {(cw[i] if i < len(cw) else ''):<{chk_w}}  "
                    f"{(fw[i] if i < len(fw) else ''):<{fnd_w}}  {aw[i] if i < len(aw) else ''}".rstrip()
                )

    errored = [r for r in report.results if r.error]
    if errored:
        lines.append("")
        lines.append("Check errors:")
        for r in errored:
            lines.append(f"  - {r.title}: {r.error}")

    waived = [f for f in report.findings if f.waived]
    if waived:
        lines.append("")
        lines.append("Waived:")
        for f in waived:
            lines.append(f"  - [{f.severity.name}] {f.display_check}: {f.title}"
                         f"{' [' + f.subject + ']' if f.subject else ''} - {f.waiver_reason}")

    if verbose:
        details = [f for f in report.active_findings if f.detail]
        if details:
            lines.append("")
            lines.append("Details:")
            for f in details:
                lines.append(f"  - {f.rule} {f.location()}".rstrip())
                for d in textwrap.wrap(f.detail, width - 6):
                    lines.append(f"      {d}")

    notes = list(report.notes) + [n for r in report.results for n in r.notes]
    if notes:
        lines.append("")
        lines.append("Notes:")
        for n in dict.fromkeys(notes):
            lines.append(f"  - {n}")

    lines.append("")
    g = report.gate
    if g.blocked:
        lines.append(_c(f"GATE: BLOCKED (mode=block, fail_on={g.fail_on.name})", "HIGH", color))
    elif g.threshold_reached:
        lines.append(_c(f"GATE: WARN - findings at or above {g.fail_on.name} (mode=warn, not blocking)",
                        "MEDIUM", color))
    else:
        lines.append(_c(f"GATE: PASS (no findings at or above {g.fail_on.name})", "OK", color))
    return "\n".join(lines) + "\n"


def _result_label(r: CheckResult) -> str:
    """Label for a clean check's row: the adapter's display name, else the check title."""
    from ..models import ADAPTER_LABELS

    if r.adapter:
        return ADAPTER_LABELS.get(r.adapter, r.adapter)
    return r.title
