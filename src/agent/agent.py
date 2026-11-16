"""Aetherion agent: the Release Readiness Agent.

One agent, two modes (plus onboarding helpers):
  mode = "check"         -> is this release safe to deploy? (read-only report)
  mode = "change_plan"   -> dry run of a cross-repo change template
  mode = "change_apply"  -> branch + apply + risk-check (+ push / open PRs if asked)
  mode = "init"          -> propose a release-agent.yaml for a repo
  mode = "validate"      -> validate a release-agent.yaml
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from aetherion_sdk import agent, toolExecutor

MODES = {
    # mode: (tool name, timeout)
    "check": ("release_check", timedelta(minutes=20)),
    "change_plan": ("change_plan", timedelta(minutes=30)),
    "change_apply": ("change_apply", timedelta(hours=2)),
    "init": ("detect_stack", timedelta(minutes=10)),
    "validate": ("validate_config", timedelta(minutes=2)),
}
_ALIASES = {"plan": "change_plan", "apply": "change_apply", "change": "change_plan",
            "detect": "init", "onboard": "init"}

_LIST_FIELDS = ("environments", "only", "skip", "targets", "formats")
_BOOL_FIELDS = ("offline", "push", "open_pr", "allow_dirty", "reuse_branch", "no_check", "keep_worktrees")


def _normalise(payload: dict[str, Any]) -> dict[str, Any]:
    """Map form fields (strings from the trigger form) onto the service payload."""
    p = {k: v for k, v in (payload or {}).items() if v not in (None, "")}
    # Field aliases from the trigger form
    if "config" in p and "config_text" not in p:
        p["config_text"] = p.pop("config")
    if "template" in p and "template_text" not in p and "template_path" not in p:
        t = str(p.pop("template"))
        # YAML content (multi-line, or a one-line `key: value`) is the template itself;
        # anything else is a path to a template file on the worker.
        s = t.strip()
        is_text = "\n" in s or (": " in s and not s.endswith((".yaml", ".yml")))
        p["template_text" if is_text else "template_path"] = t
    if "format" in p and "formats" not in p:
        p["formats"] = p.pop("format")
    for f in _LIST_FIELDS:
        if isinstance(p.get(f), str):
            p[f] = [x.strip() for x in p[f].replace("\n", ",").split(",") if x.strip()]
    for f in _BOOL_FIELDS:
        if isinstance(p.get(f), str):
            p[f] = p[f].strip().lower() in ("1", "true", "yes", "y", "on")
    return p


@agent()
async def release_readiness_agent(payload: dict[str, Any]) -> dict:
    """Release Readiness Agent entry point."""
    payload = _normalise(payload)
    mode = str(payload.pop("mode", "check")).strip().lower().replace("-", "_")
    mode = _ALIASES.get(mode, mode)
    if mode not in MODES:
        return {
            "status": "error",
            "error": f"unknown mode {mode!r}; choose one of {', '.join(MODES)}",
            "exit_code": 2,
        }
    if mode == "change_apply" and payload.get("open_pr"):
        payload["push"] = True
    tool_name, timeout = MODES[mode]
    result = await toolExecutor.execute(tool_name, payload, start_to_close_timeout=timeout)
    if isinstance(result, dict):
        result.setdefault("mode", mode)
    return result
