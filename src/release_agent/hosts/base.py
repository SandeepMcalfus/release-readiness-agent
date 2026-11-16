"""Git host adapter interface (pull requests + comments)."""

from __future__ import annotations

import os
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from ..errors import BackendError
from ..util import http
from .remote import RemoteInfo, redact

TRUNCATION_NOTE = "\n\n> _Truncated: the content exceeded this host's size limit._\n"


@dataclass
class PullRequest:
    id: Any                        # host-specific id used for API calls (number / iid / id)
    url: str | None
    title: str = ""
    draft: bool = False
    source_branch: str = ""
    target_branch: str = ""
    state: str = "open"
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "url": self.url, "title": self.title, "draft": self.draft,
            "source_branch": self.source_branch, "target_branch": self.target_branch,
            "state": self.state, "notes": list(self.notes),
        }


@dataclass
class CommentResult:
    id: Any
    action: str                    # created | updated | skipped
    url: str | None = None
    message: str = ""


def truncate_body(body: str, limit: int) -> str:
    if len(body) <= limit:
        return body
    return body[: max(0, limit - len(TRUNCATION_NOTE))] + TRUNCATION_NOTE


def ensure_marker(body: str, marker: str) -> str:
    return body if marker in body else f"{marker}\n{body}"


def first_env(*names: str) -> tuple[str | None, str | None]:
    for n in names:
        v = os.environ.get(n)
        if v:
            return n, v
    return None, None


class GitHost:
    kind: str = ""
    max_body: int = 65536
    supports_labels: bool = True

    def __init__(self, remote: RemoteInfo, api_url: str | None = None, token: str | None = None):
        self.remote = remote
        self.api_url = (api_url or self.default_api_url(remote)).rstrip("/")
        self._token = token

    # ---------------------------------------------------------------- plumbing
    @staticmethod
    def default_api_url(remote: RemoteInfo) -> str:  # pragma: no cover - overridden
        return ""

    def auth_headers(self) -> dict[str, str]:  # pragma: no cover - overridden
        return {}

    def _req(self, method: str, path: str, **kw: Any) -> http.HttpResponse:
        url = path if path.startswith("http") else f"{self.api_url}{path}"
        headers = {**self.auth_headers(), **kw.pop("headers", {})}
        try:
            return http.request(method, url, headers=headers, **kw)
        except BackendError as exc:
            hint = ""
            if exc.status in (401, 403):
                hint = f" Check that the {self.kind} token is valid and has permission on {self.remote.full_name}."
            elif exc.status == 404:
                hint = f" Repository {self.remote.full_name} not found or token lacks access."
            raise BackendError(redact(str(exc)) + hint, retryable=exc.retryable,
                               status=exc.status) from exc

    def _missing_token(self, names: Iterable[str]) -> BackendError:
        return BackendError(
            f"no {self.kind} credentials: set one of {', '.join(names)} in the environment "
            f"to open pull requests on {self.remote.full_name}"
        )

    def describe(self) -> str:
        return f"{self.kind}:{self.remote.full_name}"

    # ---------------------------------------------------------------- API
    def find_open_pr(self, source_branch: str, target_branch: str | None = None) -> PullRequest | None:
        raise NotImplementedError

    def create_pr(self, source_branch: str, target_branch: str, title: str, body: str, *,
                  draft: bool = False, labels: Iterable[str] = (),
                  reviewers: Iterable[str] = ()) -> PullRequest:
        raise NotImplementedError

    def update_pr(self, pr_id: Any, *, title: str | None = None, body: str | None = None) -> PullRequest:
        raise NotImplementedError

    def upsert_comment(self, pr_id: Any, marker: str, body: str) -> CommentResult:
        raise NotImplementedError

    def add_labels(self, pr_id: Any, labels: Iterable[str]) -> None:
        raise NotImplementedError


class NoneHost(GitHost):
    """Used when the remote is local or an unsupported host: nothing is called remotely."""

    kind = "none"

    def __init__(self, remote: RemoteInfo, reason: str = ""):
        super().__init__(remote, api_url="")
        self.reason = reason or (
            f"no supported git host for remote {remote.url or '(none)'}; "
            "set `host.kind` (github|gitlab|bitbucket|azure) in the template, "
            "or open the pull request manually"
        )

    def find_open_pr(self, source_branch, target_branch=None):
        return None

    def create_pr(self, source_branch, target_branch, title, body, *, draft=False, labels=(),
                  reviewers=()):
        return PullRequest(id=None, url=None, title=title, draft=draft,
                           source_branch=source_branch, target_branch=target_branch,
                           state="not-created", notes=[self.reason])

    def update_pr(self, pr_id, *, title=None, body=None):
        return PullRequest(id=pr_id, url=None, title=title or "", notes=[self.reason])

    def upsert_comment(self, pr_id, marker, body):
        return CommentResult(id=None, action="skipped", message=self.reason)

    def add_labels(self, pr_id, labels):
        return None
