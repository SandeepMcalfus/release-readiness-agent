"""GitHub / GitHub Enterprise Server."""

from __future__ import annotations

import urllib.parse
from collections.abc import Iterable
from typing import Any

from ..errors import BackendError
from .base import CommentResult, GitHost, PullRequest, ensure_marker, first_env, truncate_body
from .remote import RemoteInfo

PER_PAGE = 100
MAX_PAGES = 50


class GitHubHost(GitHost):
    """GitHub.com and GitHub Enterprise Server adapter (REST API v3)."""

    kind = "github"
    max_body = 65536
    TOKEN_ENV = ("GITHUB_TOKEN", "GH_TOKEN")

    @staticmethod
    def default_api_url(remote: RemoteInfo) -> str:
        """api.github.com for github.com, else the Enterprise `https://<host>/api/v3`."""
        if remote.host in ("github.com", "www.github.com", ""):
            return "https://api.github.com"
        return f"https://{remote.host}/api/v3"

    def auth_headers(self) -> dict[str, str]:
        """Bearer token (explicit, GITHUB_TOKEN or GH_TOKEN) plus GitHub API version headers.

        Raises BackendError when no token is set.
        """
        token = self._token or first_env(*self.TOKEN_ENV)[1]
        if not token:
            raise self._missing_token(self.TOKEN_ENV)
        return {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    @property
    def _repo(self) -> str:
        """API path of the repository (`/repos/<owner>/<repo>`)."""
        return (f"/repos/{urllib.parse.quote(self.remote.owner)}/"
                f"{urllib.parse.quote(self.remote.repo)}")

    def _pages(self, path: str, params: dict[str, Any] | None = None):
        """Yield items from a paginated list endpoint until a short page or MAX_PAGES."""
        for page in range(1, MAX_PAGES + 1):
            items = self._req("GET", path, params={**(params or {}), "per_page": PER_PAGE,
                                                   "page": page}).json() or []
            yield from items
            if len(items) < PER_PAGE:
                return

    @staticmethod
    def _pr(d: dict[str, Any]) -> PullRequest:
        """PullRequest from a GitHub pull request JSON object (id is the PR number)."""
        return PullRequest(
            id=d.get("number"), url=d.get("html_url"), title=d.get("title") or "",
            draft=bool(d.get("draft")), source_branch=(d.get("head") or {}).get("ref", ""),
            target_branch=(d.get("base") or {}).get("ref", ""), state=d.get("state") or "open",
        )

    def find_open_pr(self, source_branch, target_branch=None):
        """First open PR whose head is `source_branch` in the owner's repo, or None."""
        params = {"state": "open", "head": f"{self.remote.owner.split('/')[0]}:{source_branch}"}
        if target_branch:
            params["base"] = target_branch
        for d in self._pages(f"{self._repo}/pulls", params):
            if (d.get("head") or {}).get("ref") == source_branch:
                return self._pr(d)
        return None

    def create_pr(self, source_branch, target_branch, title, body, *, draft=False, labels=(),
                  reviewers=()):
        """Open a PR, then add labels and request reviewers.

        If drafts are unsupported (HTTP 422), retries as a ready PR and records a note.
        """
        payload = {"title": title, "head": source_branch, "base": target_branch,
                   "body": truncate_body(body, self.max_body), "draft": bool(draft)}
        try:
            d = self._req("POST", f"{self._repo}/pulls", json_body=payload).json()
        except BackendError as exc:
            # Draft PRs are unavailable on some plans: retry as a normal PR.
            if draft and exc.status == 422 and "draft" in str(exc).lower():
                payload["draft"] = False
                d = self._req("POST", f"{self._repo}/pulls", json_body=payload).json()
            else:
                raise
        pr = self._pr(d)
        if draft and not payload["draft"]:
            pr.notes.append("draft pull requests not supported on this repository; opened as ready")
        self._decorate(pr, labels, reviewers)
        return pr

    def _decorate(self, pr: PullRequest, labels: Iterable[str], reviewers: Iterable[str]) -> None:
        """Add labels and request reviewers on a new PR; failures become notes, not errors.

        Reviewers written as `org/team` are requested as teams, others as users.
        """
        labels, reviewers = [x for x in labels if x], [x for x in reviewers if x]
        if labels:
            try:
                self.add_labels(pr.id, labels)
            except BackendError as exc:
                pr.notes.append(f"could not add labels: {exc}")
        if reviewers:
            users = [r for r in reviewers if "/" not in r]
            teams = [r.split("/", 1)[1] for r in reviewers if "/" in r]
            try:
                self._req("POST", f"{self._repo}/pulls/{pr.id}/requested_reviewers",
                          json_body={"reviewers": users, "team_reviewers": teams})
            except BackendError as exc:
                pr.notes.append(f"could not request reviewers: {exc}")

    def update_pr(self, pr_id, *, title=None, body=None):
        """PATCH the PR's title and/or (truncated) body."""
        payload: dict[str, Any] = {}
        if title is not None:
            payload["title"] = title
        if body is not None:
            payload["body"] = truncate_body(body, self.max_body)
        d = self._req("PATCH", f"{self._repo}/pulls/{pr_id}", json_body=payload).json()
        return self._pr(d)

    def upsert_comment(self, pr_id, marker, body):
        """Edit the first issue comment containing `marker`, else post a new comment."""
        body = truncate_body(ensure_marker(body, marker), self.max_body)
        for c in self._pages(f"{self._repo}/issues/{pr_id}/comments"):
            if marker in (c.get("body") or ""):
                d = self._req("PATCH", f"{self._repo}/issues/comments/{c['id']}",
                              json_body={"body": body}).json()
                return CommentResult(id=c["id"], action="updated", url=(d or {}).get("html_url"))
        d = self._req("POST", f"{self._repo}/issues/{pr_id}/comments", json_body={"body": body}).json()
        return CommentResult(id=d.get("id"), action="created", url=d.get("html_url"))

    def add_labels(self, pr_id, labels):
        """Add the non-empty labels to the PR in one request."""
        labels = [x for x in labels if x]
        if labels:
            self._req("POST", f"{self._repo}/issues/{pr_id}/labels", json_body={"labels": labels})
