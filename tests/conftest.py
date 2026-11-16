"""Shared fixtures: build throw-away git repos with a base and a head commit."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from src.release_agent.checks.base import CheckContext, registry
from src.release_agent.config import parse_config
from src.release_agent.vcs import open_workspace

GIT_ENV = {
    "GIT_AUTHOR_NAME": "Test",
    "GIT_AUTHOR_EMAIL": "test@example.com",
    "GIT_COMMITTER_NAME": "Test",
    "GIT_COMMITTER_EMAIL": "test@example.com",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_SYSTEM": os.devnull,
}


def git(cwd: Path, *args: str) -> str:
    env = {**os.environ, **GIT_ENV}
    proc = subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {proc.stderr}")
    return proc.stdout.strip()


def write_files(root: Path, files: dict[str, str | None]) -> None:
    for rel, content in files.items():
        p = root / rel
        if content is None:
            if p.exists():
                p.unlink()
            continue
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


class RepoBuilder:
    """repo = RepoBuilder(tmp_path); repo.commit({...}, "base"); repo.commit({...}, "head")"""

    def __init__(self, root: Path, branch: str = "main"):
        self.root = root
        root.mkdir(parents=True, exist_ok=True)
        git(root, "init", "-q", "-b", branch)
        git(root, "config", "user.name", "Test")
        git(root, "config", "user.email", "test@example.com")
        git(root, "config", "commit.gpgsign", "false")

    def commit(self, files: dict[str, str | None], message: str = "commit") -> str:
        write_files(self.root, files)
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "--allow-empty", "-m", message)
        return git(self.root, "rev-parse", "HEAD")

    def write(self, files: dict[str, str | None]) -> None:
        write_files(self.root, files)

    def tag(self, name: str) -> None:
        git(self.root, "tag", name)

    def branch(self, name: str) -> None:
        git(self.root, "checkout", "-q", "-b", name)

    def checkout(self, name: str) -> None:
        git(self.root, "checkout", "-q", name)


@pytest.fixture
def repo(tmp_path: Path) -> RepoBuilder:
    return RepoBuilder(tmp_path / "repo")


def make_workspace(tmp_path: Path, base: dict[str, str | None], head: dict[str, str | None]):
    """Two-commit repo: `base` files, then `head` changes applied on top (None deletes).
    Returns a Workspace comparing base commit -> head commit."""
    r = RepoBuilder(tmp_path / "ws")
    base_sha = r.commit(base, "base")
    head_sha = r.commit(head, "head")
    return open_workspace(r.root, base=base_sha, head=head_sha)


def run_check(
    workspace,
    check: str,
    settings: dict | str | bool | None = None,
    *,
    environments=None,
    rules=None,
    offline: bool = False,
    extra_config: dict | None = None,
):
    """Run a single check adapter directly; returns (findings, ctx)."""
    raw = {"project": "test", check: settings if settings is not None else True}
    if environments is not None:
        raw["environments"] = environments
    if rules is not None:
        raw["rules"] = rules
    raw.update(extra_config or {})
    cfg = parse_config(raw)
    s = cfg.checks[check]
    check_cls = registry()[check]
    ctx = CheckContext(
        check=check,
        adapter=s.adapter,
        workspace=workspace,
        project=cfg,
        options=dict(s.options),
        environments=cfg.targets(),
        offline=offline,
    )
    findings = check_cls.adapters()[s.adapter](ctx.options).run(ctx)
    return findings, ctx


def rules_of(findings) -> list[str]:
    return sorted(f.rule for f in findings)
