"""Change-mode runner: Branch -> Apply -> Adapt -> Check & PR, once per target repo.

Safety properties:
- Local targets are never modified in place: work happens in a `git worktree` under
  `workspace_dir`, so the user's checkout (and its uncommitted changes) are untouched.
  A dirty local repo is still refused unless `allow_dirty`, because the change is built from
  the committed base branch and uncommitted work would silently not be part of it.
- `plan` never creates branches or commits; the worktree is detached and removed afterwards.
- One target failing never stops the others; each gets its own status.
- Nothing is pushed or opened unless `push` / `open_pr` is set. Pushes never force, except
  `--force-with-lease` when re-using an existing branch.
- Credentials are redacted from every message.
"""

from __future__ import annotations

import hashlib
import logging
import os
import shutil
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

from ..errors import ConfigError, GitError, ReleaseAgentError, TemplateError
from ..hosts import host_for_remote, redact
from ..vcs import GitRepo
from .actions import StepOutcome, apply_step
from .detect import detect_facts
from .template import ChangeTemplate, Target
from .templating import render_str

log = logging.getLogger("release_agent.change")

STATUSES = ("planned", "applied", "pushed", "pr-opened", "pr-updated", "no-op", "skipped-risk", "failed")
FALLBACK_IDENTITY = ("release-agent", "release-agent@users.noreply.local")
RISK_LABEL = "release-risk"


@dataclass
class ChangeSettings:
    """Run-time options for a change run (plan/apply, push/PR, workspace, parallelism...)."""

    mode: str = "plan"                     # plan | apply
    push: bool = False
    open_pr: bool = False                  # implies push
    workspace_dir: str = ".release-agent/workspace"
    parallel: int = 1
    allow_dirty: bool = False
    reuse_branch: bool = False
    only_targets: list[str] = field(default_factory=list)
    vars: dict[str, Any] = field(default_factory=dict)
    config_path: str | None = None         # fallback release-agent.yaml for repos without one
    offline_checks: bool = False
    check: bool = True
    keep_worktrees: bool = False


@dataclass
class TargetResult:
    """Outcome for one target repo: status, branch/commit, step outcomes, diff, risk and PR."""

    name: str
    source: str
    status: str = "failed"
    branch: str | None = None
    base_branch: str | None = None
    base_sha: str | None = None
    commit: str | None = None
    steps: list[StepOutcome] = field(default_factory=list)
    diff: str = ""
    changed_files: list[str] = field(default_factory=list)
    facts: dict[str, Any] = field(default_factory=dict)
    risk: dict[str, int] = field(default_factory=dict)
    risk_reached: bool = False
    gate_blocked: bool = False
    report_markdown: str | None = None
    report: Any = None
    pr_url: str | None = None
    message: str = ""
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """JSON-serialisable form of the result (the raw report object is omitted)."""
        return {
            "name": self.name, "source": self.source, "status": self.status,
            "branch": self.branch, "base_branch": self.base_branch, "base_sha": self.base_sha,
            "commit": self.commit, "changed_files": list(self.changed_files),
            "steps": [s.to_dict() for s in self.steps], "facts": _jsonable(self.facts),
            "risk": dict(self.risk), "risk_reached": self.risk_reached,
            "gate_blocked": self.gate_blocked, "pr_url": self.pr_url, "message": self.message,
            "notes": list(self.notes), "diff": self.diff,
        }


def _jsonable(d: dict[str, Any]) -> dict[str, Any]:
    """Copy of a dict with non-scalar values converted to strings, so it serialises to JSON."""
    return {k: v if isinstance(v, (str, int, float, bool, type(None))) else str(v) for k, v in d.items()}


@dataclass
class ChangeSummary:
    """All target results of one change run, plus any run-level error."""

    template_id: str
    title: str
    mode: str
    results: list[TargetResult] = field(default_factory=list)
    error: str | None = None

    @property
    def exit_code(self) -> int:
        """Process exit code for the run.

        2 on a run-level error, 1 if any target failed, was skipped for risk or hit the gate,
        else 0.
        """
        if self.error:
            return 2
        if any(r.status in ("failed", "skipped-risk") or r.gate_blocked for r in self.results):
            return 1
        return 0

    def counts(self) -> dict[str, int]:
        """Number of targets per status."""
        c: dict[str, int] = {}
        for r in self.results:
            c[r.status] = c.get(r.status, 0) + 1
        return c

    def to_dict(self) -> dict[str, Any]:
        """JSON-serialisable summary including exit code, status counts and per-target results."""
        return {"template": self.template_id, "title": self.title, "mode": self.mode,
                "error": self.error, "exit_code": self.exit_code, "counts": self.counts(),
                "results": [r.to_dict() for r in self.results]}

    def to_markdown(self, *, include_diffs: bool = True) -> str:
        """Markdown report: a per-repo status table, optionally followed by collapsible diffs."""
        lines = [f"## Change {self.template_id}: {self.title}", "",
                 f"Mode: **{self.mode}** · " + " · ".join(f"{k}: {v}" for k, v in sorted(self.counts().items()))]
        if self.error:
            lines += ["", f"**Error:** {_md_text(self.error)}"]
            return "\n".join(lines) + "\n"
        lines += ["", "| Repo | Status | Risk (H/M/L) | Branch | PR | Notes |",
                  "|---|---|---|---|---|---|"]
        for r in self.results:
            risk = (f"{r.risk.get('HIGH', 0)}/{r.risk.get('MEDIUM', 0)}/{r.risk.get('LOW', 0)}"
                    if r.risk else "–")
            note = r.message or "; ".join(r.notes[:2])
            note = _md_text(note[:200])
            pr = f"[link]({r.pr_url})" if r.pr_url else ""
            lines.append(f"| {r.name} | {r.status} | {risk} | {r.branch or ''} | {pr} | {note} |")
        if include_diffs:
            for r in self.results:
                if r.diff:
                    lines += ["", f"<details><summary>{r.name}: diff ({len(r.changed_files)} file(s))"
                              "</summary>", "", "```diff", r.diff.rstrip(), "```", "", "</details>"]
        return "\n".join(lines) + "\n"

    def to_text(self) -> str:
        """Plain-text report with one line per target (status, risk counts, PR URL, message)."""
        out = [f"Change {self.template_id}: {self.title} [{self.mode}]"]
        if self.error:
            out.append(f"ERROR: {self.error}")
        for r in self.results:
            risk = (f" risk H{r.risk.get('HIGH', 0)}/M{r.risk.get('MEDIUM', 0)}/L{r.risk.get('LOW', 0)}"
                    if r.risk else "")
            out.append(f"  {r.name:<24} {r.status:<13}{risk}"
                       + (f"  {r.pr_url}" if r.pr_url else "") + (f"  {r.message}" if r.message else ""))
        return "\n".join(out) + "\n"


def _md_text(s: str | None) -> str:
    """Plain text in a markdown table/line: HTML-escaped so GitHub does not swallow `<...>`."""
    return ((s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace("|", "\\|").replace("\r", "").replace("\n", " "))


class TargetFailed(Exception):
    """Processing of a single target failed; recorded as that target's "failed" status."""

    pass


class ChangeRunner:
    """Applies a change template to each of its targets and collects the results."""

    def __init__(self, template: ChangeTemplate, settings: ChangeSettings | None = None):
        """Store the template and settings (defaults if None) and set up per-repo locks."""
        self.tpl = template
        self.s = settings or ChangeSettings()
        self._locks: dict[str, threading.Lock] = {}
        self._locks_guard = threading.Lock()

    # ------------------------------------------------------------------ public
    def run(self) -> ChangeSummary:
        """Validate settings, create the workspace and process every target (in parallel if set).

        Validation or workspace errors are returned as `summary.error`, not raised.
        """
        summary = ChangeSummary(self.tpl.id, self.tpl.title, self.s.mode)
        try:
            targets = self._validate()
        except (TemplateError, ConfigError) as exc:
            summary.error = str(exc)
            return summary
        self.workspace = Path(self.s.workspace_dir).expanduser().resolve()
        try:
            self.workspace.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            summary.error = f"cannot create workspace directory {self.workspace}: {exc}"
            return summary
        if self.s.parallel > 1 and len(targets) > 1:
            with ThreadPoolExecutor(max_workers=self.s.parallel) as pool:
                summary.results = list(pool.map(self._run_target, targets))
        else:
            summary.results = [self._run_target(t) for t in targets]
        return summary

    # ------------------------------------------------------------------ validation
    def _validate(self) -> list[Target]:
        """Check the settings and return the targets to process (filtered by `only_targets`).

        `open_pr` turns on `push`; raises ConfigError for invalid combinations or names.
        """
        s = self.s
        if s.mode not in ("plan", "apply"):
            raise ConfigError(f"mode must be 'plan' or 'apply', got {s.mode!r}")
        if s.open_pr:
            s.push = True
        if s.mode == "plan" and s.push:
            raise ConfigError("push/open_pr need mode 'apply' (plan never commits)")
        if s.parallel < 1:
            raise ConfigError("parallel must be >= 1")
        targets = self.tpl.targets
        if s.only_targets:
            names = {t.name for t in targets}
            unknown = [n for n in s.only_targets if n not in names]
            if unknown:
                raise ConfigError(f"unknown target(s) {', '.join(unknown)}; "
                                  f"template targets: {', '.join(sorted(names))}")
            targets = [t for t in targets if t.name in s.only_targets]
        if s.config_path and not Path(s.config_path).is_file():
            raise ConfigError(f"check config not found: {s.config_path}")
        return targets

    def _lock(self, key: str) -> threading.Lock:
        """Lock for one repository, so parallel targets never share a repo at the same time."""
        with self._locks_guard:
            return self._locks.setdefault(key, threading.Lock())

    # ------------------------------------------------------------------ per target
    def _run_target(self, target: Target) -> TargetResult:
        """Resolve, branch and apply one target; any exception becomes a "failed" result.

        The worktree is removed afterwards unless `keep_worktrees` is set.
        """
        res = TargetResult(target.name, redact(target.source))
        key = target.path or target.repo or target.name
        with self._lock(key):
            wt: Path | None = None
            git: GitRepo | None = None
            try:
                git = self._resolve_repo(target, res)
                wt = self._branch(target, git, res)
                self._apply(target, git, wt, res)
            except TargetFailed as exc:
                res.status, res.message = "failed", redact(str(exc))
            except ReleaseAgentError as exc:
                res.status, res.message = "failed", redact(str(exc))
            except Exception as exc:  # noqa: BLE001 - isolate every target
                log.debug("target %s crashed", target.name, exc_info=True)
                res.status, res.message = "failed", redact(f"{type(exc).__name__}: {exc}")
            finally:
                if wt is not None and git is not None and not self.s.keep_worktrees:
                    self._remove_worktree(git, wt, res)
                elif wt is not None:
                    res.notes.append(f"worktree kept at {wt}")
        return res

    # Step 0: get a repository ------------------------------------------------
    def _resolve_repo(self, target: Target, res: TargetResult) -> GitRepo:
        """Git repo for a target: the local checkout, or a cached clone of the remote.

        Local repos must have commits and be clean (unless `allow_dirty`); remote caches under
        `<workspace>/_clones` are fetched if present, otherwise cloned fresh.
        """
        if target.path:
            p = Path(target.path)
            if not p.is_dir():
                raise TargetFailed(f"local path does not exist: {p}")
            if not GitRepo.is_repo(p):
                raise TargetFailed(f"{p} is not a git repository")
            git = GitRepo(p)
            git = GitRepo(git.toplevel())
            if not git.has_commits():
                raise TargetFailed(f"{p} has no commits")
            if git.is_dirty() and not self.s.allow_dirty:
                raise TargetFailed(
                    f"{p} has uncommitted changes; commit or stash them (the change is built from the "
                    "base branch, so they would not be included), or pass allow_dirty")
            return git
        # remote: clone (or refresh) a cache copy inside the workspace
        clones = self.workspace / "_clones"
        clones.mkdir(parents=True, exist_ok=True)
        dest = clones / f"{target.name}-{_short_hash(target.repo or '')}"
        if dest.exists() and GitRepo.is_repo(dest):
            git = GitRepo(dest)
            git.run("remote", "set-url", "origin", target.repo or "")
            proc = git.run("fetch", "--prune", "origin", check=False, timeout=600)
            if proc.returncode != 0:
                raise TargetFailed("fetch failed: " + proc.stderr.decode("utf-8", "replace").strip())
            return git
        if dest.exists():
            shutil.rmtree(dest)
        proc = subprocess.run(
            ["git", "clone", "--no-tags", "--quiet", target.repo or "", str(dest)],
            capture_output=True, timeout=900, check=False,
            env={**_env(), "GIT_TERMINAL_PROMPT": "0"},
        )
        if proc.returncode != 0:
            raise TargetFailed("clone failed: " + proc.stderr.decode("utf-8", "replace").strip())
        git = GitRepo(dest)
        if not git.has_commits():
            raise TargetFailed("cloned repository is empty")
        return git

    # Step 1: Branch -------------------------------------------------------------
    def _branch(self, target: Target, git: GitRepo, res: TargetResult) -> Path:
        """Resolve the base branch, render the change branch name and create a worktree for it.

        Refuses an existing branch unless `reuse_branch`. Plan mode uses a detached worktree;
        apply mode checks out or creates the branch. Returns the worktree path.
        """
        has_origin = git.remote_url("origin") is not None
        base_branch = target.base_branch or self.tpl.base_branch or git.default_branch()
        if not base_branch:
            raise TargetFailed("cannot determine the base branch; set base_branch in the template")
        res.base_branch = base_branch
        if has_origin:
            proc = git.run("fetch", "--no-tags", "origin",
                           f"+refs/heads/{base_branch}:refs/remotes/origin/{base_branch}",
                           check=False, timeout=600)
            if proc.returncode != 0:
                res.notes.append(f"could not fetch origin/{base_branch}; using local state")
        base_ref = next((r for r in (f"origin/{base_branch}", base_branch) if git.ref_exists(r)), None)
        if base_ref is None:
            raise TargetFailed(f"base branch {base_branch!r} not found")
        res.base_sha = git.resolve(base_ref)

        variables = self._variables(target, git, res, facts={})
        branch = render_str(self.tpl.branch, variables, "branch").strip()
        if git.run("check-ref-format", "--branch", branch, check=False).returncode != 0:
            raise TargetFailed(f"invalid branch name {branch!r}")
        if branch == base_branch:
            raise TargetFailed(f"branch {branch!r} is the base branch")
        res.branch = branch

        local_exists = git.ref_exists(f"refs/heads/{branch}")
        remote_exists = False
        if has_origin:
            ls = git.run("ls-remote", "--heads", "origin", branch, check=False, timeout=120)
            remote_exists = ls.returncode == 0 and bool(ls.stdout.strip())
            if remote_exists:
                git.run("fetch", "--no-tags", "origin",
                        f"+refs/heads/{branch}:refs/remotes/origin/{branch}", check=False, timeout=600)
        if (local_exists or remote_exists) and not self.s.reuse_branch:
            where = "locally and on origin" if local_exists and remote_exists else (
                "locally" if local_exists else "on origin")
            raise TargetFailed(f"branch {branch!r} already exists {where}; use reuse_branch "
                               "(--reuse-branch) to update it, or change 'branch' in the template")

        wt = self.workspace / f"{target.name}-{_short_hash(branch + str(git.root))}"
        self._clear_stale(git, wt)
        if self.s.mode == "plan":
            start = res.base_sha
            if self.s.reuse_branch and local_exists:
                start = git.resolve(f"refs/heads/{branch}")
            elif self.s.reuse_branch and remote_exists:
                start = git.resolve(f"origin/{branch}")
            git.run("worktree", "add", "--detach", "-f", str(wt), start)
        elif local_exists:
            proc = git.run("worktree", "add", str(wt), branch, check=False)
            if proc.returncode != 0:
                err = proc.stderr.decode("utf-8", "replace").strip()
                raise TargetFailed(f"cannot check out existing branch {branch!r}: {err}")
        elif remote_exists:
            git.run("worktree", "add", "-b", branch, str(wt), f"origin/{branch}")
        else:
            git.run("worktree", "add", "-b", branch, str(wt), res.base_sha)
        return wt

    # Steps 2-4: Apply, Adapt, Check & PR ------------------------------------------
    def _apply(self, target: Target, git: GitRepo, wt: Path, res: TargetResult) -> None:
        """Detect facts, apply the steps, stage and diff; then check, commit, push and open a PR.

        Plan mode stops after the risk check; apply mode commits, honours `on_risk: skip`, and
        pushes / opens a PR only when the settings ask for it. Sets `res.status` throughout.
        """
        wgit = GitRepo(wt)
        facts = detect_facts(wt, detectors=self.tpl.detect, git=wgit)
        res.facts = facts
        variables = self._variables(target, git, res, facts)

        for step in self.tpl.steps:
            outcome = apply_step(step, wt, variables, self.tpl)
            outcome.message = redact(outcome.message)
            res.steps.append(outcome)
            if outcome.status == "failed":
                raise TargetFailed(outcome.message or f"{step.label} failed")
            if outcome.status == "warning":
                res.notes.append(outcome.message)

        wgit.run("add", "-A")
        names = wgit.out("diff", "--cached", "--name-only")
        res.changed_files = [n for n in names.splitlines() if n]
        res.diff = redact(wgit.run("diff", "--cached", "--no-color", "--no-ext-diff",
                                   "-M").stdout.decode("utf-8", "replace"))
        head_sha = wgit.resolve("HEAD")
        ahead = head_sha != res.base_sha and wgit.run(
            "merge-base", "--is-ancestor", res.base_sha or "", head_sha, check=False).returncode == 0

        if not res.changed_files and not (self.s.mode == "apply" and self.s.reuse_branch and ahead):
            res.status = "no-op"
            res.message = "nothing to change (already applied)"
            return

        if self.s.mode == "plan":
            self._check(wt, res, variables)
            res.status = "planned"
            return

        if res.changed_files:
            message = render_str(self.tpl.commit_message, variables, "commit_message")
            args = []
            if not wgit.out("config", "user.name", check=False):
                args += ["-c", f"user.name={FALLBACK_IDENTITY[0]}"]
            if not wgit.out("config", "user.email", check=False):
                args += ["-c", f"user.email={FALLBACK_IDENTITY[1]}"]
            commit = ["commit", "-q", "-m", message]
            if self.tpl.commit_no_verify:
                commit.append("--no-verify")
            proc = wgit.run(*args, *commit, check=False)
            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout).decode("utf-8", "replace").strip()
                raise TargetFailed(f"commit failed (pre-commit hook?): {err[-500:]}")
            res.commit = wgit.resolve("HEAD")
        else:
            res.commit = head_sha
            res.notes.append("no new changes; branch already contains the change")
        res.status = "applied"

        self._check(wt, res, variables)
        if res.risk_reached and self.tpl.on_risk == "skip":
            res.status = "skipped-risk"
            res.message = "risk threshold reached; not pushed (on_risk: skip)"
            return

        if self.s.push:
            self._push(wgit, res)
        if self.s.open_pr:
            self._open_pr(git, res, variables)

    def _check(self, wt: Path, res: TargetResult, variables: dict[str, Any]) -> None:
        """Run the release-readiness risk check on the worktree against the base commit.

        Uses the repo's release-agent.yaml or the fallback config; records risk counts, gate
        state and a markdown report on `res`. Skips with a note if no config or the check fails.
        """
        if not self.s.check:
            res.notes.append("check mode skipped (check disabled)")
            return
        from ..config import find_config, load_config
        from ..engine import RunOptions, run_checks
        from ..vcs import open_workspace

        cfg_path = find_config(wt) or (Path(self.s.config_path) if self.s.config_path else None)
        if cfg_path is None:
            res.notes.append("no release-agent.yaml in repo and no fallback config: risk check skipped")
            return
        try:
            cfg = load_config(cfg_path)
            ws = open_workspace(wt, base=res.base_sha, head=None)
            report = run_checks(cfg, ws, RunOptions(offline=self.s.offline_checks))
        except ReleaseAgentError as exc:
            res.notes.append(redact(f"risk check could not run: {exc}"))
            return
        res.report = report
        counts = report.counts()
        res.risk = {k: counts.get(k, 0) for k in ("HIGH", "MEDIUM", "LOW", "INFO", "OK", "WAIVED", "ERRORS")}
        res.risk_reached = report.gate.threshold_reached
        res.gate_blocked = report.gate.blocked
        res.report_markdown = _render_markdown(report)

    def _push(self, wgit: GitRepo, res: TargetResult) -> None:
        """Push HEAD to the change branch on origin (`--force-with-lease` only when reusing)."""
        if wgit.remote_url("origin") is None:
            raise TargetFailed("cannot push: repository has no 'origin' remote")
        args = ["push", "-u", "origin", f"HEAD:refs/heads/{res.branch}"]
        if self.s.reuse_branch:
            args.insert(1, "--force-with-lease")
        proc = wgit.run(*args, check=False, timeout=900)
        if proc.returncode != 0:
            raise TargetFailed("push failed: " + proc.stderr.decode("utf-8", "replace").strip()[-500:])
        res.status = "pushed"

    def _open_pr(self, git: GitRepo, res: TargetResult, variables: dict[str, Any]) -> None:
        """Open a PR for the branch, or update the existing open one, with the risk report.

        Adds the release-risk label when the threshold is reached, and opens as a draft when
        the template asks for it or `on_risk` is open_draft and the threshold was reached.
        """
        host = host_for_remote(git.remote_url("origin"), kind=self.tpl.host_kind,
                               api_url=self.tpl.host_api_url)
        title = render_str(self.tpl.pr.title, variables, "pr.title")
        marker = f"<!-- release-agent:change:{self.tpl.id} -->"
        body = marker + "\n" + render_str(self.tpl.pr.body, variables, "pr.body").rstrip() + "\n"
        body += "\n---\n### Release readiness\n\n"
        body += res.report_markdown or "_Risk check did not run for this repository._\n"
        body += f"\n<sub>Opened by the Release Readiness Agent (change {self.tpl.id}).</sub>\n"
        labels = list(self.tpl.pr.labels) + ([RISK_LABEL] if res.risk_reached else [])
        draft = self.tpl.pr.draft or (res.risk_reached and self.tpl.on_risk == "open_draft")

        existing = host.find_open_pr(res.branch or "", res.base_branch)
        if existing is not None:
            pr = host.update_pr(existing.id, title=title, body=body)
            if labels:
                try:
                    host.add_labels(existing.id, labels)
                except ReleaseAgentError as exc:
                    res.notes.append(redact(f"could not add labels: {exc}"))
            res.pr_url = pr.url or existing.url
            res.status = "pr-updated"
        else:
            pr = host.create_pr(res.branch or "", res.base_branch or "", title, body, draft=draft,
                                labels=labels, reviewers=self.tpl.pr.reviewers)
            res.pr_url = pr.url
            res.status = "pr-opened" if pr.url else res.status
        res.notes.extend(redact(n) for n in pr.notes)

    # ------------------------------------------------------------------ helpers
    def _variables(self, target: Target, git: GitRepo, res: TargetResult,
                   facts: dict[str, Any]) -> dict[str, Any]:
        """Template variables for a target.

        Later sources win: detected facts, built-ins (repo_name, base_branch, id, date...),
        template variables, target vars, then command-line vars.
        """
        v: dict[str, Any] = {}
        v.update({k: val for k, val in facts.items()})
        v.update({
            "repo_name": target.name, "target": target.name,
            "default_branch": git.default_branch(), "base_branch": res.base_branch,
            "id": self.tpl.id, "title": self.tpl.title, "description": self.tpl.description,
            "date": date.today().isoformat(),
        })
        if res.branch:
            v["branch"] = res.branch
        v.update(self.tpl.variables)
        v.update(target.vars)
        v.update(self.s.vars)
        return v

    def _clear_stale(self, git: GitRepo, wt: Path) -> None:
        """Prune worktrees and remove any leftover worktree directory at `wt` from earlier runs."""
        git.run("worktree", "prune", check=False)
        if wt.exists():
            git.run("worktree", "remove", "--force", str(wt), check=False)
            if wt.exists():
                shutil.rmtree(wt, ignore_errors=True)
            git.run("worktree", "prune", check=False)

    def _remove_worktree(self, git: GitRepo, wt: Path, res: TargetResult) -> None:
        """Remove the target's worktree and prune; a failure is only noted on the result."""
        try:
            git.run("worktree", "remove", "--force", str(wt), check=False)
            if wt.exists():
                shutil.rmtree(wt, ignore_errors=True)
            git.run("worktree", "prune", check=False)
        except GitError as exc:  # pragma: no cover
            res.notes.append(f"could not remove worktree {wt}: {exc}")


def _render_markdown(report: Any) -> str:
    """Markdown risk report for a PR body; falls back to a minimal findings table on error."""
    try:
        from ..report import render  # provided by the report package

        return render(report, "markdown")
    except Exception:  # noqa: BLE001 - fall back to a minimal summary
        c = report.counts()
        lines = [f"**{c.get('HIGH', 0)} HIGH · {c.get('MEDIUM', 0)} MEDIUM · {c.get('OK', 0)} OK**", "",
                 "| Severity | Check | Finding | Action before deploy |", "|---|---|---|---|"]
        for f in sorted(report.active_findings, key=lambda f: -int(f.severity)):
            lines.append(f"| {f.severity.name} | {f.display_check} | {f.title} | {f.action} |")
        return "\n".join(lines) + "\n"


def _short_hash(s: str) -> str:
    """First 8 hex chars of the SHA-1 of a string (used to name clone/worktree dirs)."""
    return hashlib.sha1(s.encode("utf-8")).hexdigest()[:8]


def _env() -> dict[str, str]:
    """Copy of the current process environment."""
    return dict(os.environ)
