"""Azure DevOps Repos."""

from __future__ import annotations

import base64
import os
import urllib.parse
from typing import Any

from .base import CommentResult, GitHost, PullRequest, ensure_marker, truncate_body
from .remote import RemoteInfo

API = {"api-version": "7.0"}


def _branch(ref: str | None) -> str:
    """Branch name with any `refs/heads/` prefix removed ("" for None)."""
    ref = ref or ""
    return ref[len("refs/heads/"):] if ref.startswith("refs/heads/") else ref


class AzureDevOpsHost(GitHost):
    """Azure DevOps Repos adapter (REST API 7.0)."""

    kind = "azure"
    max_body = 4000  # Azure DevOps rejects longer PR descriptions
    TOKEN_ENV = ("AZURE_DEVOPS_TOKEN", "SYSTEM_ACCESSTOKEN")

    @staticmethod
    def default_api_url(remote: RemoteInfo) -> str:
        """`https://dev.azure.com/<organization>`."""
        return f"https://dev.azure.com/{urllib.parse.quote(remote.organization or '')}"

    def auth_headers(self) -> dict[str, str]:
        """Basic auth from a PAT (explicit or AZURE_DEVOPS_TOKEN), else Bearer SYSTEM_ACCESSTOKEN.

        Raises BackendError when neither is available.
        """
        pat = self._token or os.environ.get("AZURE_DEVOPS_TOKEN")
        if pat:
            return {"Authorization": "Basic " + base64.b64encode(f":{pat}".encode()).decode()}
        sys_token = os.environ.get("SYSTEM_ACCESSTOKEN")
        if sys_token:
            return {"Authorization": f"Bearer {sys_token}"}
        raise self._missing_token(self.TOKEN_ENV)

    @property
    def _repo(self) -> str:
        """API path prefix of the repository within its project."""
        return (f"/{urllib.parse.quote(self.remote.project or '')}/_apis/git/repositories/"
                f"{urllib.parse.quote(self.remote.repo)}")

    def _web(self, pr_id: Any) -> str:
        """Browser URL of a pull request."""
        return f"{self.remote.web_url}/pullrequest/{pr_id}"

    def _pr(self, d: dict[str, Any]) -> PullRequest:
        """PullRequest from an Azure DevOps pull request JSON object."""
        return PullRequest(
            id=d.get("pullRequestId"), url=self._web(d.get("pullRequestId")),
            title=d.get("title") or "", draft=bool(d.get("isDraft")),
            source_branch=_branch(d.get("sourceRefName")), target_branch=_branch(d.get("targetRefName")),
            state=d.get("status") or "active",
        )

    def find_open_pr(self, source_branch, target_branch=None):
        """First active PR from `source_branch`, paging 100 at a time (stops after ~5000)."""
        params = {**API, "searchCriteria.status": "active",
                  "searchCriteria.sourceRefName": f"refs/heads/{source_branch}"}
        if target_branch:
            params["searchCriteria.targetRefName"] = f"refs/heads/{target_branch}"
        skip = 0
        while True:
            data = self._req("GET", f"{self._repo}/pullrequests",
                             params={**params, "$top": 100, "$skip": skip}).json() or {}
            values = data.get("value") or []
            for d in values:
                if _branch(d.get("sourceRefName")) == source_branch:
                    return self._pr(d)
            if len(values) < 100 or skip > 5000:
                return None
            skip += 100

    def create_pr(self, source_branch, target_branch, title, body, *, draft=False, labels=(),
                  reviewers=()):
        """Create a PR with optional reviewers (by id), then add labels.

        A labelling failure is recorded in the PR's notes instead of raising.
        """
        payload: dict[str, Any] = {
            "sourceRefName": f"refs/heads/{source_branch}",
            "targetRefName": f"refs/heads/{target_branch}",
            "title": title, "description": truncate_body(body, self.max_body), "isDraft": bool(draft),
        }
        revs = [r for r in reviewers if r]
        if revs:
            payload["reviewers"] = [{"id": r} for r in revs]
        pr = self._pr(self._req("POST", f"{self._repo}/pullrequests", params=API,
                                json_body=payload).json())
        if [x for x in labels if x]:
            try:
                self.add_labels(pr.id, labels)
            except Exception as exc:  # noqa: BLE001 - label failure must not lose the PR
                pr.notes.append(f"could not add labels: {exc}")
        return pr

    def update_pr(self, pr_id, *, title=None, body=None):
        """PATCH the PR's title and/or (truncated) description."""
        payload: dict[str, Any] = {}
        if title is not None:
            payload["title"] = title
        if body is not None:
            payload["description"] = truncate_body(body, self.max_body)
        return self._pr(self._req("PATCH", f"{self._repo}/pullrequests/{pr_id}", params=API,
                                  json_body=payload).json())

    def upsert_comment(self, pr_id, marker, body):
        """Edit the first non-deleted thread comment containing `marker`, else start a thread."""
        body = truncate_body(ensure_marker(body, marker), 150_000)
        base = f"{self._repo}/pullRequests/{pr_id}/threads"
        threads = (self._req("GET", base, params=API).json() or {}).get("value") or []
        for t in threads:
            for c in t.get("comments") or []:
                if not c.get("isDeleted") and marker in (c.get("content") or ""):
                    self._req("PATCH", f"{base}/{t['id']}/comments/{c['id']}", params=API,
                              json_body={"content": body})
                    return CommentResult(id=f"{t['id']}/{c['id']}", action="updated")
        d = self._req("POST", base, params=API, json_body={
            "comments": [{"parentCommentId": 0, "content": body, "commentType": 1}], "status": 1,
        }).json() or {}
        return CommentResult(id=d.get("id"), action="created")

    def add_labels(self, pr_id, labels):
        """Add each non-empty label to the PR, one request per label."""
        for name in [x for x in labels if x]:
            self._req("POST", f"{self._repo}/pullRequests/{pr_id}/labels", params=API,
                      json_body={"name": name})
