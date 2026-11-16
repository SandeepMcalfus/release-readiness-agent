"""Git host adapters: open/update pull requests and upsert report comments.

Supported: GitHub (+ Enterprise), GitLab (+ self-managed, subgroups), Bitbucket Cloud,
Azure DevOps. Credentials come from the environment only:

    github     GITHUB_TOKEN | GH_TOKEN
    gitlab     GITLAB_TOKEN | CI_JOB_TOKEN
    bitbucket  BITBUCKET_TOKEN | BITBUCKET_USERNAME + BITBUCKET_APP_PASSWORD
    azure      AZURE_DEVOPS_TOKEN (PAT) | SYSTEM_ACCESSTOKEN (pipelines)
"""

from __future__ import annotations

from ..errors import BackendError
from .azure import AzureDevOpsHost
from .base import CommentResult, GitHost, NoneHost, PullRequest
from .bitbucket import BitbucketHost
from .github import GitHubHost
from .gitlab import GitLabHost
from .remote import RemoteInfo, parse_remote, redact, redact_url

HOSTS: dict[str, type[GitHost]] = {
    "github": GitHubHost,
    "gitlab": GitLabHost,
    "bitbucket": BitbucketHost,
    "azure": AzureDevOpsHost,
}
_ALIASES = {"azure-devops": "azure", "azuredevops": "azure", "ado": "azure", "ghe": "github",
            "github-enterprise": "github", "bitbucket-cloud": "bitbucket"}


def host_for_remote(remote_url: str | None, kind: str | None = None,
                    api_url: str | None = None, token: str | None = None) -> GitHost:
    """Pick the adapter for a remote URL. `kind` overrides detection (e.g. GitHub Enterprise on a
    custom domain); `api_url` overrides the API base URL."""
    info = parse_remote(remote_url or "")
    k = (kind or "").strip().lower() or None
    if k:
        k = _ALIASES.get(k, k)
        if k == "none":
            return NoneHost(info, "host.kind is 'none': pull requests are not opened automatically")
        if k not in HOSTS:
            raise BackendError(f"unknown git host kind {kind!r}; expected one of "
                               f"{', '.join(sorted(HOSTS))} or none")
    else:
        k = info.kind
    if k not in HOSTS:
        return NoneHost(info)
    if not info.repo or (k != "azure" and not info.owner):
        return NoneHost(info, f"cannot determine owner/repository from remote {info.url!r}")
    if k == "azure" and not info.organization:
        return NoneHost(info, f"remote {info.url!r} is not an Azure DevOps repository URL")
    return HOSTS[k](info, api_url=api_url, token=token)


__all__ = [
    "AzureDevOpsHost", "BitbucketHost", "CommentResult", "GitHost", "GitHubHost", "GitLabHost",
    "HOSTS", "NoneHost", "PullRequest", "RemoteInfo", "host_for_remote", "parse_remote", "redact",
    "redact_url",
]
