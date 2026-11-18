"""Bitbucket Cloud."""

from __future__ import annotations

import base64
import os
import urllib.parse
from typing import Any

from .base import CommentResult, GitHost, PullRequest, ensure_marker, truncate_body
from .remote import RemoteInfo

MAX_PAGES = 50


class BitbucketHost(GitHost):
    """Bitbucket Cloud adapter (API 2.0); pull request labels are not supported."""

    kind = "bitbucket"
    max_body = 32768
    supports_labels = False
    TOKEN_ENV = ("BITBUCKET_TOKEN", "BITBUCKET_USERNAME+BITBUCKET_APP_PASSWORD")

    @staticmethod
    def default_api_url(remote: RemoteInfo) -> str:
        """The Bitbucket Cloud API base URL."""
        return "https://api.bitbucket.org/2.0"

    def auth_headers(self) -> dict[str, str]:
        """Bearer token (explicit or BITBUCKET_TOKEN), else Basic auth from username/app password.

        Raises BackendError when no credentials are set.
        """
        token = self._token or os.environ.get("BITBUCKET_TOKEN")
        if token:
            return {"Authorization": f"Bearer {token}"}
        user, pw = os.environ.get("BITBUCKET_USERNAME"), os.environ.get("BITBUCKET_APP_PASSWORD")
        if user and pw:
            cred = base64.b64encode(f"{user}:{pw}".encode()).decode()
            return {"Authorization": f"Basic {cred}"}
        raise self._missing_token(self.TOKEN_ENV)

    @property
    def _repo(self) -> str:
        """API path of the repository (`/repositories/<owner>/<repo>`)."""
        return (f"/repositories/{urllib.parse.quote(self.remote.owner)}/"
                f"{urllib.parse.quote(self.remote.repo)}")

    def _pages(self, path: str, params: dict[str, Any] | None = None):
        """Yield items from a paginated endpoint, following `next` links for up to MAX_PAGES."""
        r = self._req("GET", path, params={**(params or {}), "pagelen": 50})
        for _ in range(MAX_PAGES):
            data = r.json() or {}
            yield from data.get("values") or []
            nxt = data.get("next")
            if not nxt:
                return
            r = self._req("GET", nxt)

    @staticmethod
    def _pr(d: dict[str, Any]) -> PullRequest:
        """PullRequest from a Bitbucket pull request JSON object."""
        return PullRequest(
            id=d.get("id"), url=((d.get("links") or {}).get("html") or {}).get("href"),
            title=d.get("title") or "", draft=bool(d.get("draft")),
            source_branch=(((d.get("source") or {}).get("branch")) or {}).get("name", ""),
            target_branch=(((d.get("destination") or {}).get("branch")) or {}).get("name", ""),
            state=(d.get("state") or "OPEN").lower(),
        )

    def find_open_pr(self, source_branch, target_branch=None):
        """First OPEN PR from `source_branch` (and into `target_branch`, if given), or None."""
        q = f'state="OPEN" AND source.branch.name="{source_branch}"'
        if target_branch:
            q += f' AND destination.branch.name="{target_branch}"'
        for d in self._pages(f"{self._repo}/pullrequests", {"q": q}):
            pr = self._pr(d)
            if pr.source_branch == source_branch:
                return pr
        return None

    def create_pr(self, source_branch, target_branch, title, body, *, draft=False, labels=(),
                  reviewers=()):
        """Create a PR that closes its source branch on merge, with optional reviewers.

        Reviewers in `{...}` form are UUIDs, others account ids; labels only add a note.
        """
        payload: dict[str, Any] = {
            "title": title, "description": truncate_body(body, self.max_body),
            "source": {"branch": {"name": source_branch}},
            "destination": {"branch": {"name": target_branch}},
            "close_source_branch": True, "draft": bool(draft),
        }
        revs = [r for r in reviewers if r]
        if revs:
            payload["reviewers"] = [{"uuid": r} if r.startswith("{") else {"account_id": r} for r in revs]
        pr = self._pr(self._req("POST", f"{self._repo}/pullrequests", json_body=payload).json())
        if [x for x in labels if x]:
            pr.notes.append("Bitbucket Cloud has no pull request labels; labels were not applied")
        return pr

    def update_pr(self, pr_id, *, title=None, body=None):
        """PUT the PR's title and/or (truncated) description."""
        payload: dict[str, Any] = {}
        if title is not None:
            payload["title"] = title
        if body is not None:
            payload["description"] = truncate_body(body, self.max_body)
        return self._pr(self._req("PUT", f"{self._repo}/pullrequests/{pr_id}", json_body=payload).json())

    def upsert_comment(self, pr_id, marker, body):
        """Edit the first non-deleted comment containing `marker`, else post a new one."""
        body = truncate_body(ensure_marker(body, marker), self.max_body)
        base = f"{self._repo}/pullrequests/{pr_id}/comments"
        for c in self._pages(base):
            if not c.get("deleted") and marker in ((c.get("content") or {}).get("raw") or ""):
                self._req("PUT", f"{base}/{c['id']}", json_body={"content": {"raw": body}})
                return CommentResult(id=c["id"], action="updated")
        d = self._req("POST", base, json_body={"content": {"raw": body}}).json()
        return CommentResult(id=d.get("id"), action="created",
                             url=((d.get("links") or {}).get("html") or {}).get("href"))

    def add_labels(self, pr_id, labels):
        """Do nothing: Bitbucket Cloud has no PR labels."""
        return None  # not supported by Bitbucket Cloud
