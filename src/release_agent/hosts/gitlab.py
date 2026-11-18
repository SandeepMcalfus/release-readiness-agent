"""GitLab.com and self-managed GitLab (subgroups supported)."""

from __future__ import annotations

import urllib.parse
from typing import Any

from ..errors import BackendError
from .base import CommentResult, GitHost, PullRequest, ensure_marker, first_env, truncate_body
from .remote import RemoteInfo

PER_PAGE = 100
MAX_PAGES = 50


class GitLabHost(GitHost):
    """GitLab adapter (API v4); pull requests are merge requests, identified by iid."""

    kind = "gitlab"
    max_body = 1_000_000
    TOKEN_ENV = ("GITLAB_TOKEN", "CI_JOB_TOKEN")

    @staticmethod
    def default_api_url(remote: RemoteInfo) -> str:
        """`https://<host>/api/v4`, defaulting to gitlab.com."""
        return f"https://{remote.host or 'gitlab.com'}/api/v4"

    def auth_headers(self) -> dict[str, str]:
        """PRIVATE-TOKEN header, or JOB-TOKEN when only CI_JOB_TOKEN is set.

        Raises BackendError when no token is available.
        """
        if self._token:
            return {"PRIVATE-TOKEN": self._token}
        name, token = first_env(*self.TOKEN_ENV)
        if not token:
            raise self._missing_token(self.TOKEN_ENV)
        return {"JOB-TOKEN": token} if name == "CI_JOB_TOKEN" else {"PRIVATE-TOKEN": token}

    @property
    def _project(self) -> str:
        """API path of the project, using its URL-encoded full path as the id."""
        return "/projects/" + urllib.parse.quote(self.remote.full_name, safe="")

    def _pages(self, path: str, params: dict[str, Any] | None = None):
        """Yield items from a paginated endpoint.

        Stops on an empty or short page, an empty X-Next-Page header, or after MAX_PAGES.
        """
        for page in range(1, MAX_PAGES + 1):
            r = self._req("GET", path, params={**(params or {}), "per_page": PER_PAGE, "page": page})
            items = r.json() or []
            yield from items
            nxt = {k.lower(): v for k, v in r.headers.items()}.get("x-next-page")
            if not items or len(items) < PER_PAGE or nxt == "":
                return

    @staticmethod
    def _pr(d: dict[str, Any]) -> PullRequest:
        """PullRequest from a GitLab merge request JSON object (id is the iid)."""
        return PullRequest(
            id=d.get("iid"), url=d.get("web_url"), title=d.get("title") or "",
            draft=bool(d.get("draft") or d.get("work_in_progress")),
            source_branch=d.get("source_branch") or "", target_branch=d.get("target_branch") or "",
            state=d.get("state") or "opened",
        )

    def find_open_pr(self, source_branch, target_branch=None):
        """First opened merge request from `source_branch`, or None."""
        params = {"state": "opened", "source_branch": source_branch}
        if target_branch:
            params["target_branch"] = target_branch
        for d in self._pages(f"{self._project}/merge_requests", params):
            if d.get("source_branch") == source_branch:
                return self._pr(d)
        return None

    def create_pr(self, source_branch, target_branch, title, body, *, draft=False, labels=(),
                  reviewers=()):
        """Create a merge request that removes its source branch on merge.

        Drafts get a "Draft:" title prefix; reviewers are looked up by username and set
        afterwards, with failures and unknown users recorded as notes.
        """
        if draft and not title.lower().startswith(("draft:", "[draft]")):
            title = f"Draft: {title}"
        payload: dict[str, Any] = {
            "source_branch": source_branch, "target_branch": target_branch, "title": title,
            "description": truncate_body(body, self.max_body), "remove_source_branch": True,
        }
        labels = [x for x in labels if x]
        if labels:
            payload["labels"] = ",".join(labels)
        pr = self._pr(self._req("POST", f"{self._project}/merge_requests", json_body=payload).json())
        reviewers = [r for r in reviewers if r]
        if reviewers:
            ids, missing = [], []
            for name in reviewers:
                try:
                    users = self._req("GET", "/users", params={"username": name}).json() or []
                except BackendError:
                    users = []
                (ids.append(users[0]["id"]) if users else missing.append(name))
            if ids:
                try:
                    self._req("PUT", f"{self._project}/merge_requests/{pr.id}",
                              json_body={"reviewer_ids": ids})
                except BackendError as exc:
                    pr.notes.append(f"could not set reviewers: {exc}")
            if missing:
                pr.notes.append(f"unknown GitLab users: {', '.join(missing)}")
        return pr

    def update_pr(self, pr_id, *, title=None, body=None):
        """PUT the merge request's title and/or (truncated) description."""
        payload: dict[str, Any] = {}
        if title is not None:
            payload["title"] = title
        if body is not None:
            payload["description"] = truncate_body(body, self.max_body)
        return self._pr(self._req("PUT", f"{self._project}/merge_requests/{pr_id}",
                                  json_body=payload).json())

    def upsert_comment(self, pr_id, marker, body):
        """Edit the first non-system note containing `marker`, else post a new note."""
        body = truncate_body(ensure_marker(body, marker), self.max_body)
        base = f"{self._project}/merge_requests/{pr_id}/notes"
        for n in self._pages(base, {"sort": "asc"}):
            if not n.get("system") and marker in (n.get("body") or ""):
                self._req("PUT", f"{base}/{n['id']}", json_body={"body": body})
                return CommentResult(id=n["id"], action="updated")
        d = self._req("POST", base, json_body={"body": body}).json()
        return CommentResult(id=d.get("id"), action="created")

    def add_labels(self, pr_id, labels):
        """Add the non-empty labels to the merge request."""
        labels = [x for x in labels if x]
        if labels:
            self._req("PUT", f"{self._project}/merge_requests/{pr_id}",
                      json_body={"add_labels": ",".join(labels)})
