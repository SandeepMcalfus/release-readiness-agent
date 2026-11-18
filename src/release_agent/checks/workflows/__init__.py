"""Workflow changes check (BPMN).

Flags process-definition changes that need an in-flight migration plan before deploy.
"""

from __future__ import annotations

from ..base import Check, Opt, register_check


@register_check
class WorkflowsCheck(Check):
    """Workflow changes check: BPMN process changes that affect in-flight instances."""

    name = "workflows"
    title = "Workflow changes"
    description = (
        "Detects BPMN process changes that affect in-flight instances "
        "(removed wait states, renamed/deleted processes, message correlation changes)."
    )
    default_adapter = "bpmn"
    COMMON_OPTIONS = {
        "exclude": Opt(list, [], "Extra globs to ignore", item_type=str),
    }


from . import bpmn  # noqa: E402,F401  (registers the adapter)
