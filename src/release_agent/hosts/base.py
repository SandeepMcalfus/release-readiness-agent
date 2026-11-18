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
    """Host-neutral view of a pull/merge request, plus notes about partial failures."""

    id: Any                        # host-specific id used for API calls (number / iid / id)
    url: str | None
    title: str = ""
    draft: bool = False
    source_branch: str = ""
    target_branch: str = ""
    state: str = "open"
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Plain dict of all fields (notes copied), e.g. for JSON output."""
        return {
            "id": self.id, "url": self.url, "title": self.title, "draft": self.draft,
            "source_branch": self.source_branch, "target_branch": self.target_branch,
            "state": self.state, "notes": list(self.notes),
        }


@dataclass
class CommentResult:
    """Outcome of posting a PR comment: its id, what was done, and an optional URL/message."""

    id: Any
    action: str                    # created | updated | skipped
    url: str | None = None
    message: str = ""


def truncate_body(body: str, limit: int) -> str:
    """Body cut to fit `limit` characters, ending with a truncation note if it was too long."""
    if len(body) <= limit:
        return body
    return body[: max(0, limit - len(TRUNCATION_NOTE))] + TRUNCATION_NOTE


def ensure_marker(body: str, marker: str) -> str:
    """Body with `marker` prepended on its own line unless it already contains it.

    The marker lets a later run find and update its own comment.
    """
    return body if marker in body else f"{marker}\n{body}"


def first_env(*names: str) -> tuple[str | None, str | None]:
    """(name, value) of the first environment variable that is set and non-empty, else Nones."""
    for n in names:
        v = os.environ.get(n)
        if v:
            return n, v
    return None, None


class GitHost:
    """Base adapter for a git hosting service: finds, creates and updates PRs and comments.

    Subclasses supply the API URL, auth headers and the API methods.
    """

    kind: str = ""
    max_body: int = 65536
    supports_labels: bool = True

    def __init__(self, remote: RemoteInfo, api_url: str | None = None, token: str | None = None):
        """Bind to `remote`; `api_url` defaults to the host's public API, `token` to env vars."""
        self.remote = remote
        self.api_url = (api_url or self.default_api_url(remote)).rstrip("/")
        self._token = token

    # ---------------------------------------------------------------- plumbing
    @staticmethod
    def default_api_url(remote: RemoteInfo) -> str:  # pragma: no cover - overridden
        """API base URL to use for `remote` when none is configured."""
        return ""

    def auth_headers(self) -> dict[str, str]:  # pragma: no cover - overridden
        """HTTP headers that authenticate API requests."""
        return {}

    def _req(self, method: str, path: str, **kw: Any) -> http.HttpResponse:
        """Authenticated API request; `path` is relative to api_url unless it is a full URL.

        Errors are re-raised with secrets redacted and a hint for 401/403/404 responses.
        """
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
        """Error (returned, not raised) naming the env vars that would supply credentials."""
        return BackendError(
            f"no {self.kind} credentials: set one of {', '.join(names)} in the environment "
            f"to open pull requests on {self.remote.full_name}"
        )

    def describe(self) -> str:
        """Short `kind:owner/repo` label for messages."""
        return f"{self.kind}:{self.remote.full_name}"

    # ---------------------------------------------------------------- API
    def find_open_pr(self, source_branch: str, target_branch: str | None = None) -> PullRequest | None:
        """Open PR from `source_branch` (optionally into `target_branch`), or None."""
        raise NotImplementedError

    def create_pr(self, source_branch: str, target_branch: str, title: str, body: str, *,
                  draft: bool = False, labels: Iterable[str] = (),
                  reviewers: Iterable[str] = ()) -> PullRequest:
        """Open a new PR and return it."""
        raise NotImplementedError

    def update_pr(self, pr_id: Any, *, title: str | None = None, body: str | None = None) -> PullRequest:
        """Change a PR's title and/or description and return the updated PR."""
        raise NotImplementedError

    def upsert_comment(self, pr_id: Any, marker: str, body: str) -> CommentResult:
        """Update the PR comment containing `marker`, or create one if none exists."""
        raise NotImplementedError

    def add_labels(self, pr_id: Any, labels: Iterable[str]) -> None:
        """Add labels to a PR."""
        raise NotImplementedError


class NoneHost(GitHost):
    """Used when the remote is local or an unsupported host: nothing is called remotely."""

    kind = "none"

    def __init__(self, remote: RemoteInfo, reason: str = ""):
        """Remember why no host is available; the reason is attached to every result."""
        super().__init__(remote, api_url="")
        self.reason = reason or (
            f"no supported git host for remote {remote.url or '(none)'}; "
            "set `host.kind` (github|gitlab|bitbucket|azure) in the template, "
            "or open the pull request manually"
        )

    def find_open_pr(self, source_branch, target_branch=None):
        """Always None: there is no host to search."""
        return None

    def create_pr(self, source_branch, target_branch, title, body, *, draft=False, labels=(),
                  reviewers=()):
        """Placeholder PR in state "not-created" carrying the reason as a note."""
        return PullRequest(id=None, url=None, title=title, draft=draft,
                           source_branch=source_branch, target_branch=target_branch,
                           state="not-created", notes=[self.reason])

    def update_pr(self, pr_id, *, title=None, body=None):
        """Placeholder PR carrying the reason as a note; nothing is updated."""
        return PullRequest(id=pr_id, url=None, title=title or "", notes=[self.reason])

    def upsert_comment(self, pr_id, marker, body):
        """Result with action "skipped" and the reason; no comment is posted."""
        return CommentResult(id=None, action="skipped", message=self.reason)

    def add_labels(self, pr_id, labels):
        """Do nothing."""
        return None
