"""Check-mode engine: run every enabled check, apply rules/waivers, decide the gate."""

from __future__ import annotations

import logging
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import date

from . import __version__
from .checks.base import CheckContext, registry
from .config import ProjectConfig
from .errors import ConfigError
from .models import CheckResult, CheckStatus, Finding, GateDecision, Report, Severity
from .vcs import Workspace

log = logging.getLogger("release_agent")


@dataclass
class RunOptions:
    """Per-run settings for check mode: check selection, environments and gate overrides."""

    only: list[str] = field(default_factory=list)
    skip: list[str] = field(default_factory=list)
    environments: list[str] = field(default_factory=list)
    offline: bool = False               # never call external systems (secret stores, ...)
    mode: str | None = None             # override gating.mode
    fail_on: Severity | None = None     # override gating.fail_on
    parallel: int = 4
    today: date | None = None           # for waiver expiry (tests)


def run_checks(config: ProjectConfig, workspace: Workspace, opts: RunOptions | None = None) -> Report:
    """Run the selected, enabled checks against the workspace and build the Report.

    Checks run in a thread pool when parallel > 1; rules and waivers are then applied
    and the gate decided. Raises ConfigError for unknown names in only/skip.
    """
    opts = opts or RunOptions()
    reg = registry()
    for name in [*opts.only, *opts.skip]:
        if name not in reg:
            raise ConfigError(f"unknown check {name!r}; available: {', '.join(sorted(reg))}")

    envs = config.targets(opts.environments or None)
    selected = []
    for name, settings in config.checks.items():
        if not settings.enabled:
            continue
        if opts.only and name not in opts.only:
            continue
        if name in opts.skip:
            continue
        selected.append(settings)

    notes = list(workspace.notes)
    if not selected:
        notes.append("No checks enabled. Enable checks in release-agent.yaml.")

    def run_one(settings) -> CheckResult:  # noqa: ANN001
        """Run one check's adapter and wrap its findings, status and timing in a CheckResult.

        A crash becomes an ERROR result with a single check-error finding.
        """
        check_cls = reg[settings.name]
        adapter_cls = check_cls.adapters()[settings.adapter]
        ctx = CheckContext(
            check=settings.name,
            adapter=settings.adapter,
            workspace=workspace,
            project=config,
            options=dict(settings.options),
            environments=envs,
            offline=opts.offline,
            log=log.getChild(settings.name),
        )
        started = time.monotonic()
        try:
            findings = list(adapter_cls(ctx.options).run(ctx) or [])
            error = None
        except Exception as exc:  # isolate: one broken check never hides the others
            log.debug("check %s crashed:\n%s", settings.name, traceback.format_exc())
            findings = []
            error = f"{type(exc).__name__}: {exc}"
        elapsed = int((time.monotonic() - started) * 1000)

        if error:
            f = ctx.finding(
                "check-error",
                config.gating.check_errors,
                "Check could not complete",
                action="Fix the check error and re-run before deploying",
                detail=error,
            )
            return CheckResult(settings.name, check_cls.title, CheckStatus.ERROR, [f],
                               settings.adapter, elapsed, error, ctx.notes)

        for f in findings:
            f.check = settings.name
            if f.adapter is None:
                f.adapter = settings.adapter
        if ctx.unverified:
            status = CheckStatus.UNVERIFIED
        elif ctx.skipped and not findings:
            status = CheckStatus.SKIPPED
        else:
            status = CheckStatus.PASSED
        return CheckResult(settings.name, check_cls.title, status, findings, settings.adapter,
                           elapsed, None, ctx.notes, ctx.summary)

    if opts.parallel > 1 and len(selected) > 1:
        with ThreadPoolExecutor(max_workers=opts.parallel) as pool:
            results = list(pool.map(run_one, selected))
    else:
        results = [run_one(s) for s in selected]

    for r in results:
        _apply_rules(r, config, opts)

    gate = decide_gate(results, config, opts)
    return Report(
        project=config.project,
        base=workspace.base_label,
        head=workspace.head_label,
        environments=[e.name for e in envs],
        results=results,
        gate=gate,
        repo=str(workspace.root),
        notes=notes,
        changed_files=len(workspace.changes),
        agent_version=__version__,
    )


def _apply_rules(result: CheckResult, config: ProjectConfig, opts: RunOptions) -> None:
    """Apply disabled rules, severity overrides and waivers to a result, in place.

    Also drops duplicate findings and recomputes the status (FINDINGS if any unwaived
    finding is above INFO), leaving ERROR and UNVERIFIED results' status alone.
    """
    kept: list[Finding] = []
    seen: set[str] = set()
    for f in result.findings:
        if config.rule_disabled(f.rule) and f.rule != f"{f.check}.check-error":
            continue
        override = config.severity_override(f.rule)
        if override is not None and override != f.severity:
            f.original_severity = f.severity
            f.severity = override
        for w in config.waivers:
            if w.matches(f):
                if w.is_expired(opts.today):
                    result.notes.append(
                        f"Waiver for {w.rule} expired on {w.expires}; finding is active again."
                    )
                    continue
                f.waived = True
                f.waiver_reason = w.reason + (f" (expires {w.expires})" if w.expires else "")
                break
        # De-duplicate identical findings (same rule/file/subject/env/title)
        if f.fingerprint in seen:
            continue
        seen.add(f.fingerprint)
        kept.append(f)
    result.findings = kept
    if result.status not in (CheckStatus.ERROR, CheckStatus.UNVERIFIED):
        if any(not f.waived and f.severity > Severity.INFO for f in kept):
            result.status = CheckStatus.FINDINGS
        elif result.status != CheckStatus.SKIPPED:
            result.status = CheckStatus.PASSED


def decide_gate(results: list[CheckResult], config: ProjectConfig, opts: RunOptions) -> GateDecision:
    """Decide the gate: list unwaived findings at or above fail_on.

    The threshold is reached if there are any; the release is blocked only in block mode.
    """
    mode = (opts.mode or config.gating.mode).lower()
    fail_on = opts.fail_on or config.gating.fail_on
    reasons = []
    for r in results:
        for f in r.findings:
            if not f.waived and f.severity >= fail_on:
                reasons.append(f"[{f.severity.name}] {f.display_check}: {f.title}"
                               + (f" ({f.subject})" if f.subject else ""))
    reached = bool(reasons)
    return GateDecision(mode, fail_on, reached and mode == "block", reached, reasons)
