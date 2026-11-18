"""Framework-neutral entry points used by the Aetherion tools (and usable from any runtime).

Every function takes and returns plain JSON-serialisable dicts so they can cross a
workflow/activity boundary. Errors are returned as {"status": "error", ...}, never raised,
so a workflow can report them instead of retrying a deterministic failure forever.
"""

from __future__ import annotations

import logging
import re
import shutil
import tempfile
import traceback
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import __version__
from .errors import ConfigError, ReleaseAgentError
from .models import Severity

log = logging.getLogger("release_agent")


def _as_list(v: Any) -> list[str]:
    """Normalise a payload value to a list of strings; strings are split on commas/whitespace."""
    if v is None or v == "":
        return []
    if isinstance(v, str):
        return [x.strip() for x in re.split(r"[,\s]+", v) if x.strip()]
    return [str(x) for x in v]


def _truthy(v: Any) -> bool:
    """Interpret a payload flag as a bool; strings like "1", "true", "yes", "on" count as True."""
    if isinstance(v, str):
        return v.strip().lower() in ("1", "true", "yes", "y", "on")
    return bool(v)


def _safe(fn: Callable[[dict[str, Any]], dict[str, Any]]):
    """Decorator that turns exceptions from an entry point into {"status": "error", ...} dicts."""

    def wrapper(payload: dict[str, Any] | None) -> dict[str, Any]:
        """Call fn with a copy of the payload, returning an error dict instead of raising."""
        payload = dict(payload or {})
        try:
            return fn(payload)
        except ReleaseAgentError as exc:
            return {"status": "error", "error_type": type(exc).__name__, "error": str(exc),
                    "exit_code": exc.exit_code, "agent_version": __version__}
        except Exception as exc:  # pragma: no cover - unexpected
            log.exception("unexpected failure")
            return {"status": "error", "error_type": type(exc).__name__, "error": str(exc),
                    "trace": traceback.format_exc(limit=5), "exit_code": 3,
                    "agent_version": __version__}

    wrapper.__name__ = fn.__name__
    wrapper.__doc__ = fn.__doc__
    return wrapper


class _RepoCheckout:
    """Use a local path, or clone a URL into a temp dir (full history, blobs on demand)."""

    def __init__(self, payload: dict[str, Any]):
        """Read repo_path/repo, repo_url and checkout/head from the payload.

        A URL given as repo_path or repo is treated as repo_url.
        """
        self.path = payload.get("repo_path") or payload.get("repo") or "."
        self.url = payload.get("repo_url")
        if isinstance(self.path, str) and re.match(r"^(https?://|git@|ssh://)", self.path):
            self.url, self.path = self.path, None
        self.ref = payload.get("checkout") or payload.get("head")
        self._tmp: str | None = None

    def __enter__(self) -> Path:
        """Return the local repo path, or clone the URL to a temp dir and check out the ref."""
        if not self.url:
            p = Path(self.path).expanduser().resolve()
            if not p.is_dir():
                raise ConfigError(f"repository path not found: {p}")
            return p
        from .vcs import GitRepo

        self._tmp = tempfile.mkdtemp(prefix="release-agent-")
        dest = Path(self._tmp) / "repo"
        GitRepo(self._tmp).run("clone", "--quiet", "--filter=blob:none", "--no-checkout", self.url, str(dest),
                               timeout=900)
        git = GitRepo(dest)
        git.run("fetch", "--quiet", "--tags", "origin", timeout=900, check=False)
        target = self.ref or "HEAD"
        git.run("checkout", "--quiet", "--detach", target if git.ref_exists(target) else f"origin/{target}")
        return dest

    def __exit__(self, *exc: Any) -> None:
        """Delete the temporary clone, if one was made."""
        if self._tmp:
            shutil.rmtree(self._tmp, ignore_errors=True)


@_safe
def release_check(payload: dict[str, Any]) -> dict[str, Any]:
    """CHECK mode. Payload keys (all optional):
    repo_path | repo_url, base, head, release, environments, only, skip, offline,
    mode (warn|block), fail_on, config_path | config_text, formats (list: markdown/html/sarif/text).
    """
    from .config import load_config
    from .engine import RunOptions, run_checks
    from .report import render
    from .vcs import open_workspace

    with _RepoCheckout(payload) as repo:
        head = payload.get("head")
        if payload.get("repo_url") or (payload.get("repo") or "").startswith(("http", "git@", "ssh://")):
            head = head or "HEAD"  # cloned checkout: compare refs, not a working tree
        ws = open_workspace(repo, base=payload.get("base") or None, head=head or None,
                            release=payload.get("release") or None)
        if payload.get("config_text"):
            cfg = load_config(text=str(payload["config_text"]))
        else:
            cfg = load_config(payload.get("config_path"), repo_root=None if payload.get("config_path") else ws.root)
        opts = RunOptions(
            only=_as_list(payload.get("only")),
            skip=_as_list(payload.get("skip")),
            environments=_as_list(payload.get("environments")),
            offline=_truthy(payload.get("offline", False)),
            mode=payload.get("mode") or None,
            fail_on=Severity.parse(payload["fail_on"]) if payload.get("fail_on") else None,
        )
        report = run_checks(cfg, ws, opts)
        formats = _as_list(payload.get("formats")) or ["markdown"]
        rendered = {fmt: render(report, fmt) for fmt in formats if fmt != "json"}
        return {
            "status": "blocked" if report.gate.blocked else "ok",
            "exit_code": 1 if report.gate.blocked else 0,
            "counts": report.counts(),
            "gate": report.gate.to_dict(),
            "report": report.to_dict(),
            "rendered": rendered,
            "agent_version": __version__,
        }


def _change(payload: dict[str, Any], mode: str) -> dict[str, Any]:
    """Shared body of change_plan/change_apply: load the template and run it in the given mode.

    Returns the run summary as a dict and markdown, with status "ok" or "failed".
    """
    from .change import ChangeRunner, ChangeSettings, load_template

    if payload.get("template_text"):
        base_dir = payload.get("template_dir") or "."
        tpl = load_template(text=str(payload["template_text"]), base_dir=base_dir)
    elif payload.get("template_path"):
        tpl = load_template(payload["template_path"])
    else:
        raise ConfigError("change mode needs 'template_path' or 'template_text'")
    open_pr = _truthy(payload.get("open_pr", False))
    settings = ChangeSettings(
        mode=mode,
        push=_truthy(payload.get("push", False)) or open_pr,
        open_pr=open_pr,
        workspace_dir=payload.get("workspace_dir") or ".release-agent/workspace",
        parallel=int(payload.get("parallel") or 1),
        allow_dirty=_truthy(payload.get("allow_dirty", False)),
        reuse_branch=_truthy(payload.get("reuse_branch", False)),
        only_targets=_as_list(payload.get("targets")),
        vars=dict(payload.get("vars") or {}),
        config_path=payload.get("config_path"),
        offline_checks=_truthy(payload.get("offline", False)),
        check=not _truthy(payload.get("no_check", False)),
        keep_worktrees=_truthy(payload.get("keep_worktrees", False)),
    )
    summary = ChangeRunner(tpl, settings).run()
    return {
        "status": "ok" if summary.exit_code == 0 else "failed",
        "exit_code": summary.exit_code,
        "summary": summary.to_dict(),
        "markdown": summary.to_markdown(),
        "agent_version": __version__,
    }


@_safe
def change_plan(payload: dict[str, Any]) -> dict[str, Any]:
    """CHANGE mode, dry run: per-repo diffs, nothing committed."""
    return _change(payload, "plan")


@_safe
def change_apply(payload: dict[str, Any]) -> dict[str, Any]:
    """CHANGE mode: branch, apply, commit, risk-check; push/open_pr when requested."""
    return _change(payload, "apply")


@_safe
def detect_stack(payload: dict[str, Any]) -> dict[str, Any]:
    """Propose a release-agent.yaml for a repository."""
    from .detect import detect

    with _RepoCheckout(payload) as repo:
        det = detect(repo)
        return {"status": "ok", "config_yaml": det.to_yaml(), "checks": det.checks,
                "environments": det.environments, "evidence": det.evidence}


@_safe
def validate_config(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate release-agent.yaml given as config_text or config_path."""
    from .config import load_config

    if payload.get("config_text"):
        cfg = load_config(text=str(payload["config_text"]))
    else:
        cfg = load_config(payload.get("config_path"),
                          repo_root=payload.get("repo_path") if not payload.get("config_path") else None)
    return {
        "status": "ok",
        "project": cfg.project,
        "checks": {n: {"enabled": s.enabled, "adapter": s.adapter} for n, s in cfg.checks.items()},
        "environments": [e.name for e in cfg.environments],
        "gating": {"mode": cfg.gating.mode, "fail_on": cfg.gating.fail_on.name},
    }
