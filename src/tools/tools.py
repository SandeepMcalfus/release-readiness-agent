"""Aetherion tool activities for the Release Readiness Agent.

Each tool is a thin async wrapper around `src.release_agent.service`. The core work is
blocking (git, file parsing, HTTP), so it runs in a worker thread to keep the activity
event loop responsive. Every tool takes one JSON payload dict and returns a JSON dict;
failures come back as {"status": "error", ...} instead of raising, so the workflow does
not retry deterministic errors such as a bad config.
"""

from __future__ import annotations

import asyncio
from typing import Any

from aetherion_sdk import tool

try:  # imported as `src.tools.tools` (package install, tests)
    from ..release_agent import service
except ImportError:  # imported as top-level `tools.tools` by the Aetherion runtime (src/ on sys.path)
    from release_agent import service


@tool()
async def release_check(payload: dict[str, Any]) -> dict[str, Any]:
    """CHECK mode: is this release safe to deploy? Read-only risk report."""
    return await asyncio.to_thread(service.release_check, payload)


@tool()
async def change_plan(payload: dict[str, Any]) -> dict[str, Any]:
    """CHANGE mode dry run: show the per-repo diff for a change template."""
    return await asyncio.to_thread(service.change_plan, payload)


@tool()
async def change_apply(payload: dict[str, Any]) -> dict[str, Any]:
    """CHANGE mode: branch, apply, risk-check, and optionally push and open PRs."""
    return await asyncio.to_thread(service.change_apply, payload)


@tool()
async def detect_stack(payload: dict[str, Any]) -> dict[str, Any]:
    """Propose a release-agent.yaml for a repository (project onboarding)."""
    return await asyncio.to_thread(service.detect_stack, payload)


@tool()
async def validate_config(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate a release-agent.yaml."""
    return await asyncio.to_thread(service.validate_config, payload)
