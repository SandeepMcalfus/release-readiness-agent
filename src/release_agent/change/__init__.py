"""Change mode: roll one change template out to many repos, one risk-checked PR per repo.

    from src.release_agent.change import load_template, ChangeRunner, ChangeSettings
    summary = ChangeRunner(load_template("ts-4109.yaml"), ChangeSettings(mode="plan")).run()

See `template.py` for the template schema and `runner.py` for the per-repo flow.
"""

from .actions import StepOutcome, apply_step, condition_matches
from .detect import detect_facts
from .runner import STATUSES, ChangeRunner, ChangeSettings, ChangeSummary, TargetResult
from .template import ChangeTemplate, Step, Target, load_template, parse_template
from .templating import render, render_any, render_str

__all__ = [
    "STATUSES", "ChangeRunner", "ChangeSettings", "ChangeSummary", "ChangeTemplate", "Step",
    "StepOutcome", "Target", "TargetResult", "apply_step", "condition_matches", "detect_facts",
    "load_template", "parse_template", "render", "render_any", "render_str",
]
